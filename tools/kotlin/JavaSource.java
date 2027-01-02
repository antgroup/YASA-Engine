import com.google.gson.Gson;
import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.*;
import javax.tools.ToolProvider;
import java.io.*;
import java.nio.file.Path;
import java.util.*;

/** Lower attributed Java trees, without executing project code or annotation processors. */
public final class JavaSource {
    record Request(List<String> files,List<String> classpath,String output) {}
    private final Trees trees;
    private final CompilationUnitTree unit;
    JavaSource(Trees trees,CompilationUnitTree unit){this.trees=trees;this.unit=unit;}
    Element element(Tree t){return trees.getElement(TreePath.getPath(unit,t));}
    Map<String,Object> node(Tree t,String kind,Object... fields){
        var n=new LinkedHashMap<String,Object>();
        n.put("kind",kind);
        var pos=trees.getSourcePositions();
        long start=Math.max(0,pos.getStartPosition(unit,t));
        long end=Math.max(start,pos.getEndPosition(unit,t));
        for(long p:new long[]{start,end}){
            var lines=unit.getLineMap();
            // Map.of has unspecified iteration order across compiler processes.
            var position=new LinkedHashMap<String,Long>();
            position.put("line",lines.getLineNumber(p));
            position.put("column",lines.getColumnNumber(p));
            n.put(n.containsKey("start")?"end":"start",position);
        }
        for(int i=0;i<fields.length;i+=2)n.put((String)fields[i],fields[i+1]);
        return n;
    }
    String key(ExecutableElement e){
        return e.getEnclosingElement()+"."+e.getSimpleName()+"("+String.join(",",e.getParameters().stream().map(p->p.asType().toString()).toList())+")";
    }
    Object call(Tree t,List<? extends ExpressionTree> args,ExpressionTree select){
        var fn=(ExecutableElement)element(t);
        var n=node(t,"call","name",fn.getSimpleName().toString(),"target",key(fn),"args",args.stream().map(this::expr).toList(),"result",fn.getReturnType().toString());
        if(select==null)n.put("dispatch","new");
        else if(fn.getKind()==ElementKind.CONSTRUCTOR)n.put("dispatch","delegate");
        else if(fn.getModifiers().contains(Modifier.STATIC))n.put("dispatch","static");
        else if(select instanceof MemberSelectTree m){
            n.put("receiver",expr(m.getExpression()));
            if(m.getExpression().toString().equals("super"))n.put("dispatch","super");
        }
        return n;
    }
    final Map<Element,Integer> slots=new IdentityHashMap<>();
    int slot(Tree t){return slots.computeIfAbsent(element(t),k->slots.size());}
    Object receiver(Tree t,ExpressionTree explicit){
        Element field=element(t);
        if(field.getModifiers().contains(Modifier.STATIC))return node(t,"static","owner",field.getEnclosingElement().toString());
        return explicit==null?node(t,"this"):expr(explicit);
    }
    Object expr(Tree t){
        if(t==null)return null;
        if(t instanceof ParenthesizedTree p)return expr(p.getExpression());
        if(t instanceof BlockTree b)return node(t,"block","body",b.getStatements().stream().map(this::expr).toList());
        if(t instanceof ExpressionStatementTree e)return expr(e.getExpression());
        if(t instanceof BreakTree b&&b.getLabel()==null)return node(t,"break");
        if(t instanceof ContinueTree c&&c.getLabel()==null)return node(t,"continue");
        if(t instanceof EmptyStatementTree)return node(t,"block","body",List.of());
        if(t instanceof WhileLoopTree w)return node(t,"while","test",expr(w.getCondition()),"body",expr(w.getStatement()),"post",false);
        if(t instanceof DoWhileLoopTree w)return node(t,"while","test",expr(w.getCondition()),"body",expr(w.getStatement()),"post",true);
        if(t instanceof ForLoopTree f)return node(t,"javaFor","init",f.getInitializer().stream().map(this::expr).toList(),
            "test",f.getCondition()==null?node(t,"boolean","value",true):expr(f.getCondition()),
            "update",f.getUpdate().stream().map(this::expr).toList(),"body",expr(f.getStatement()));
        if(t instanceof EnhancedForLoopTree f)return node(t,"for","name",f.getVariable().getName().toString(),"slot",slot(f.getVariable()),"range",expr(f.getExpression()),"body",expr(f.getStatement()));
        if(t instanceof UnaryTree u){
            String op=switch(t.getKind()){
                case POSTFIX_INCREMENT,PREFIX_INCREMENT->"++";case POSTFIX_DECREMENT,PREFIX_DECREMENT->"--";
                case LOGICAL_COMPLEMENT->"!";case UNARY_MINUS->"-";case UNARY_PLUS->"+";
                default->throw new IllegalArgumentException("Unsupported Java unary operation "+t.getKind());
            };
            return node(t,"unary","op",op,"expr",expr(u.getExpression()),"suffix",t.getKind().name().startsWith("POSTFIX"));
        }
        if(t instanceof ReturnTree r)return node(t,"return","expr",expr(r.getExpression()));
        if(t instanceof ThrowTree r)return node(t,"throw","expr",expr(r.getExpression()));
        if(t instanceof TryTree a && a.getResources().isEmpty()){
            var handlers=a.getCatches().stream().map(h->node(h,"catch","name",h.getParameter().getName().toString(),
                "type",element(h.getParameter()).asType().toString(),"body",expr(h.getBlock()))).toList();
            return node(t,"try","body",expr(a.getBlock()),"handlers",handlers,"finally",expr(a.getFinallyBlock()));
        }
        if(t instanceof IfTree i)return node(t,"if","test",expr(i.getCondition()),"yes",expr(i.getThenStatement()),"no",expr(i.getElseStatement()));
        if(t instanceof ConditionalExpressionTree i)return node(t,"if","test",expr(i.getCondition()),"yes",expr(i.getTrueExpression()),"no",expr(i.getFalseExpression()));
        if(t instanceof VariableTree v && v.getInitializer()!=null)return node(t,"local","slot",slot(t),"name",v.getName().toString(),"type",element(t).asType().toString(),"init",expr(v.getInitializer()));
        if(t instanceof MethodInvocationTree m)return call(t,m.getArguments(),m.getMethodSelect());
        if(t instanceof NewClassTree c && c.getClassBody()==null)return call(t,c.getArguments(),null);
        if(t instanceof LiteralTree l){
            Object v=l.getValue();
            if(v==null||v instanceof Boolean||v instanceof String||v instanceof Integer)
                return node(t,v==null?"null":v instanceof String?"text":v instanceof Boolean?"boolean":"number","value",v);
        }
        if(t instanceof IdentifierTree i){
            String name=i.getName().toString();
            if(name.equals("this")||name.equals("super"))return node(t,name);
            if(element(t).getKind()==ElementKind.FIELD)return node(t,"member","receiver",receiver(t,null),"name",name);
            return node(t,"ref","name",name,"slot",slot(t));
        }
        if(t instanceof MemberSelectTree m)return node(t,"member","receiver",receiver(t,m.getExpression()),"name",m.getIdentifier().toString());
        if(t instanceof AssignmentTree a)return node(t,"binary","op","=","left",expr(a.getVariable()),"right",expr(a.getExpression()));
        if(t instanceof BinaryTree b)return node(t,"binary","op",operator(t),"left",expr(b.getLeftOperand()),"right",expr(b.getRightOperand()));
        if(t instanceof CompoundAssignmentTree a)return node(t,"binary","op",operator(t)+"=","left",expr(a.getVariable()),"right",expr(a.getExpression()));
        throw new IllegalArgumentException("Unsupported Java source expression "+t.getKind()+" in "+unit.getSourceFile().getName());
    }
    String operator(Tree t){
        return switch(t.getKind()){
            case PLUS,PLUS_ASSIGNMENT->"+"; case MINUS,MINUS_ASSIGNMENT->"-";case MULTIPLY,MULTIPLY_ASSIGNMENT->"*";
            case DIVIDE,DIVIDE_ASSIGNMENT->"/";case REMAINDER,REMAINDER_ASSIGNMENT->"%";
            case LESS_THAN->"<";case GREATER_THAN->">";case LESS_THAN_EQUAL->"<=";case GREATER_THAN_EQUAL->">=";
            case EQUAL_TO->"===";case NOT_EQUAL_TO->"!==";case CONDITIONAL_AND->"&&";case CONDITIONAL_OR->"||";
            default->throw new IllegalArgumentException("Unsupported Java operator "+t.getKind());
        };
    }
    Object method(MethodTree m,List<Object> initializers){
        var fn=(ExecutableElement)element(m);
        var params=m.getParameters().stream().map(p->node(p,"param","slot",slot(p),"name",p.getName().toString(),"type",element(p).asType().toString())).toList();
        var body=new ArrayList<Object>();
        if(m.getBody()!=null)for(var s:m.getBody().getStatements()){
            if(fn.getKind()==ElementKind.CONSTRUCTOR&&s instanceof ExpressionStatementTree e&&e.getExpression() instanceof MethodInvocationTree c&&c.getMethodSelect().toString().equals("super")){
                if(!key((ExecutableElement)element(c)).equals("java.lang.Object.<init>()"))body.add(expr(s));
                body.addAll(initializers);
            }else body.add(expr(s));
        }
        var mods=fn.getModifiers();
        boolean entry=mods.containsAll(Set.of(Modifier.PUBLIC,Modifier.STATIC))&&fn.getSimpleName().contentEquals("main")
            &&fn.getReturnType().toString().equals("void")&&key(fn).endsWith("(java.lang.String[])");
        return node(m,"function","key",key(fn),"name",fn.getSimpleName().toString(),"params",params,"block",true,"body",body,
            "entry",entry,"result",fn.getReturnType().toString(),"modality",m.getBody()==null?"ABSTRACT":
            mods.contains(Modifier.FINAL)||mods.contains(Modifier.STATIC)||mods.contains(Modifier.PRIVATE)?"FINAL":"OPEN");
    }
    Object declaration(Tree t){
        if(!(t instanceof ClassTree c)||!(t.getKind()==Tree.Kind.CLASS||t.getKind()==Tree.Kind.INTERFACE))throw new IllegalArgumentException("Unsupported Java declaration "+t.getKind());
        var cls=(TypeElement)element(t);
        var supers=new ArrayList<String>();
        if(c.getExtendsClause()!=null)supers.add(cls.getSuperclass().toString());
        cls.getInterfaces().forEach(i->supers.add(i.toString()));
        var members=new ArrayList<Object>();var init=new ArrayList<Object>();
        var statics=new ArrayList<Object>();
        for(var m:c.getMembers())if(m instanceof VariableTree v){
            var name=v.getName().toString();
            boolean shared=element(m).getModifiers().contains(Modifier.STATIC);
            String type=element(m).asType().toString();
            members.add(node(m,"field","name",name,"type",type,"shared",shared));
            if(v.getInitializer()!=null)(shared?statics:init).add(node(m,"binary","op","=","left",node(m,"member","receiver",receiver(m,null),"name",name),"right",expr(v.getInitializer())));
        }else if(m instanceof BlockTree block)(block.isStatic()?statics:init).add(expr(block));
        else if(!(m instanceof MethodTree))throw new IllegalArgumentException("Unsupported Java member "+m.getKind());
        if(!statics.isEmpty())members.add(node(c,"function","name","<clinit>","key",cls.getQualifiedName()+".<clinit>()","params",List.of(),
            "block",true,"body",statics,"result","void","modality","FINAL"));
        for(var m:c.getMembers())if(m instanceof MethodTree fn)members.add(method(fn,init));
        return node(t,"class","name",cls.getSimpleName().toString(),"id",cls.getQualifiedName().toString(),"supers",supers,
            "isInterface",cls.getKind()==ElementKind.INTERFACE,"modality",cls.getModifiers().contains(Modifier.ABSTRACT)?"ABSTRACT":"OPEN",
            "parameters",cls.getTypeParameters().stream().map(Object::toString).toList(),"members",members);
    }
    public static void main(String[] args)throws Exception{
        var gson=new Gson();
        var req=gson.fromJson(new InputStreamReader(System.in,java.nio.charset.StandardCharsets.UTF_8),Request.class);
        var compiler=ToolProvider.getSystemJavaCompiler();
        var cp=new ArrayList<>(req.classpath);cp.add(Path.of("k2/kotlin-stdlib.jar").toAbsolutePath().toString());
        var output=new TreeMap<String,Object>();
        try(var manager=compiler.getStandardFileManager(null,null,java.nio.charset.StandardCharsets.UTF_8)){
            var task=(JavacTask)compiler.getTask(null,manager,null,List.of("-proc:none","-implicit:none","--release","17","-classpath",String.join(File.pathSeparator,cp)),null,manager.getJavaFileObjectsFromStrings(req.files));
            var units=task.parse();task.analyze();
            for(var u:units){
                var src=new JavaSource(Trees.instance(task),u);
                output.put(Path.of(u.getSourceFile().toUri()).toString(),Map.of("frontend","k2-fir","javaSource",true,
                    "pkg",u.getPackageName()==null?"":u.getPackageName().toString(),"body",u.getTypeDecls().stream().map(src::declaration).toList()));
            }
        }
        System.out.print(gson.toJson(output));
    }
}
