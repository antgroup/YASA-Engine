import com.google.gson.Gson;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import javax.tools.ToolProvider;
import org.jetbrains.kotlin.cli.common.ExitCode;
import org.jetbrains.kotlin.cli.common.messages.*;
import org.jetbrains.kotlin.cli.jvm.K2JVMCompiler;
import org.jetbrains.kotlin.config.Services;
import org.jetbrains.org.objectweb.asm.*;
import org.jetbrains.org.objectweb.asm.tree.*;

// Compile in a disposable directory. No project build scripts, annotation processors,
// user plugins or reflection over application classes.
public final class JvmFrontend implements MessageCollector {
    record Request(List<String> files, List<String> classpath, String output) {}
    record Diagnostic(int line,int column,String call) {}
    record Edge(String target,String dispatch,int line) {}
    record Method(String name,String key,int line,boolean entry,boolean abstractMethod,List<Edge> calls) {}
    record Definition(String name,List<String> supers,boolean isInterface,List<Method> methods) {}
    static final class Unit {
        final List<Definition> classes=new ArrayList<>();
        final List<Diagnostic> diagnostics=new ArrayList<>();
    }
    private final Map<String,Unit> units=new TreeMap<>();
    private boolean errors;
    private static final Pattern CALL=Pattern.compile("([\\p{L}_][\\p{L}\\p{N}_]*)\\s*\\(");
    public void clear(){errors=false;units.values().forEach(u->u.diagnostics.clear());}
    public boolean hasErrors(){return errors;}
    public void report(CompilerMessageSeverity severity,String message,CompilerMessageSourceLocation loc){
        if(severity.isError()){
            errors=true;
            System.err.println((loc==null?"":loc.getPath()+":"+loc.getLine()+":"+loc.getColumn()+" ")+message);
        }
        if(loc==null||!message.startsWith("[UNREACHABLE_CODE]")||loc.getLineContent()==null)return;
        var unit=units.get(loc.getPath());
        int offset=loc.getColumn()-1;
        if(unit==null||offset<0||offset>=loc.getLineContent().length())return;
        var match=CALL.matcher(loc.getLineContent().substring(offset));
        if(match.lookingAt())unit.diagnostics.add(new Diagnostic(loc.getLine(),loc.getColumn(),match.group(1)));
    }
    static String dotted(String internal){return internal.replace('/','.');}
    static String key(String owner,String name,String desc){return dotted(owner)+"."+name+desc;}
    static Method method(String owner,MethodNode m){
        var calls=new ArrayList<Edge>();
        int line=1,first=0;
        for(var item:m.instructions){
            if(item instanceof LineNumberNode l){line=l.line;if(first==0)first=line;}
            if(item instanceof MethodInsnNode call){
                String kind=switch(call.getOpcode()){
                    case Opcodes.INVOKESTATIC -> "static";
                    case Opcodes.INVOKESPECIAL -> "special";
                    case Opcodes.INVOKEINTERFACE -> "interface";
                    default -> "virtual";
                };
                calls.add(new Edge(key(call.owner,call.name,call.desc),kind,line));
            } else if(item instanceof InvokeDynamicInsnNode dynamic){
                for(Object arg:dynamic.bsmArgs)if(arg instanceof Handle h && h.getTag()>=Opcodes.H_INVOKEVIRTUAL)
                    calls.add(new Edge(key(h.getOwner(),h.getName(),h.getDesc()),"bootstrap-reference",line));
            }
        }
        boolean entry=(m.access&Opcodes.ACC_SYNTHETIC)==0 && m.name.equals("main") && (m.access&(Opcodes.ACC_PUBLIC|Opcodes.ACC_STATIC))==9 &&
            (m.desc.equals("()V")||m.desc.equals("([Ljava/lang/String;)V"));
        return new Method(m.name,key(owner,m.name,m.desc),Math.max(1,first),entry,(m.access&Opcodes.ACC_ABSTRACT)!=0,calls);
    }
    void read(Path file)throws IOException{
        var c=new ClassNode();
        new ClassReader(Files.readAllBytes(file)).accept(c,ClassReader.SKIP_FRAMES);
        if(c.sourceFile==null)throw new IOException("Missing SourceFile: "+c.name);
        var paths=units.keySet().stream().filter(f->Path.of(f).getFileName().toString().equals(c.sourceFile)).toList();
        if(paths.size()>1){
            var pkg=dotted(c.name.substring(0,c.name.lastIndexOf('/')+1));
            var candidates=new ArrayList<String>();
            for(String path:paths){
                var m=Pattern.compile("(?m)^\\s*package\\s+([\\w.]+)").matcher(Files.readString(Path.of(path)));
                if((m.find()?m.group(1)+".":"").equals(pkg))candidates.add(path);
            }
            paths=candidates;
        }
        if(paths.size()!=1)throw new IOException("Ambiguous JVM source mapping: "+c.name);
        var supers=new ArrayList<String>();
        if(c.superName!=null)supers.add(dotted(c.superName));
        c.interfaces.forEach(i->supers.add(dotted(i)));
        var methods=c.methods.stream().map(m->method(c.name,m)).toList();
        units.get(paths.get(0)).classes.add(new Definition(dotted(c.name),supers,(c.access&Opcodes.ACC_INTERFACE)!=0,methods));
    }
    void compile(Request req)throws Exception{
        req.files.forEach(f->units.put(f,new Unit()));
        var classpath=new ArrayList<>(req.classpath);
        classpath.add(0,Path.of("k2/kotlin-stdlib.jar").toAbsolutePath().toString());
        var cp=String.join(File.pathSeparator,classpath);
        var flags=new ArrayList<>(List.of("-no-reflect","-no-stdlib","-Wextra","-Xrender-internal-diagnostic-names",
            "-language-version","2.2","-jvm-target","17","-classpath",cp,"-d",req.output));
        flags.addAll(req.files);
        var compiler=new K2JVMCompiler();
        var arguments=compiler.createArguments();
        compiler.parseArguments(flags.toArray(String[]::new),arguments);
        if(req.files.stream().anyMatch(f->f.endsWith(".kt")) && compiler.exec(this,Services.EMPTY,arguments)!=ExitCode.OK)throw new IOException("K2 analysis failed");
        var javaFiles=req.files.stream().filter(f->f.endsWith(".java")).toList();
        if(!javaFiles.isEmpty()){
            var javac=ToolProvider.getSystemJavaCompiler();
            if(javac==null)throw new IOException("Mixed compilation needs a JDK");
            var options=new ArrayList<>(List.of("-proc:none","-implicit:none","-g","-encoding","UTF-8",
                "--release","17","-classpath",req.output+File.pathSeparator+cp,"-d",req.output));
            options.addAll(javaFiles);
            if(javac.run(null,System.err,System.err,options.toArray(String[]::new))!=0)throw new IOException("Java analysis failed");
        }
        try(var files=Files.walk(Path.of(req.output))){
            for(Path path:files.filter(p->p.toString().endsWith(".class")).sorted().toList())read(path);
        }
    }
    public static void main(String[] args)throws Exception{
        var gson=new Gson();
        var parser=new JvmFrontend();
        parser.compile(gson.fromJson(new InputStreamReader(System.in,java.nio.charset.StandardCharsets.UTF_8),Request.class));
        System.out.print(gson.toJson(parser.units));
    }
}
