import org.jetbrains.kotlin.cli.pipeline.*;
import org.jetbrains.kotlin.cli.pipeline.jvm.*;
import org.jetbrains.kotlin.cli.common.messages.*;
import org.jetbrains.kotlin.cli.jvm.K2JVMCompiler;
import org.jetbrains.kotlin.config.Services;
import org.jetbrains.kotlin.com.intellij.openapi.util.Disposer;
import org.jetbrains.kotlin.fir.*;
import org.jetbrains.kotlin.fir.declarations.*;
import org.jetbrains.kotlin.fir.expressions.*;
import org.jetbrains.kotlin.fir.references.*;
import org.jetbrains.kotlin.fir.resolve.dfa.FirControlFlowGraphReferenceImpl;
import org.jetbrains.kotlin.fir.visitors.FirVisitor;
import org.jetbrains.kotlin.KtPsiSourceElement;
import org.jetbrains.kotlin.fir.symbols.impl.*;
import java.util.*;
import com.google.gson.Gson;
import org.jetbrains.kotlin.KtSourceElement;
import org.jetbrains.kotlin.com.intellij.psi.PsiElement;
import org.jetbrains.kotlin.psi.*;
import org.jetbrains.kotlin.fir.types.*;
import org.jetbrains.kotlin.fir.expressions.impl.FirResolvedArgumentList;
import org.jetbrains.kotlin.fir.resolve.dfa.cfg.CFGNode;
import java.io.*;
import java.nio.file.*;
import java.util.regex.*;

// K2 2.2.21 compiler internals. Do not link any K1 descriptors in this JVM.
public final class FirFrontend extends SourceExpressions {
    record Request(List<String> files,List<String> classpath,String output) {}
    private final Map<PsiElement,FirFunction> functions=new IdentityHashMap<>();
    private final Map<KtClass,FirRegularClass> classes=new LinkedHashMap<>();
    private final Map<PsiElement,FirFunctionCall> calls=new IdentityHashMap<>();
    private final Map<PsiElement,FirVariable> variables=new IdentityHashMap<>();
    private final Map<PsiElement,String> types=new IdentityHashMap<>();
    private final Set<PsiElement> fields=Collections.newSetFromMap(new IdentityHashMap<>());
    private final Map<String,List<String>> bases=new TreeMap<>();
    private final Map<String,Set<String>> methods=new TreeMap<>();
    private final Map<String,String> concrete=new TreeMap<>();

    static PsiElement psi(KtSourceElement source){
        return source instanceof KtPsiSourceElement p?p.getPsi():null;
    }
    static String type(Object t){
        String s=t.toString().replace('/','.').replaceFirst("^\\{[^}]+\\} ","");
        var m=Pattern.compile("(@ExtensionFunctionType )?kotlin.Function(\\d+)<(.+)>").matcher(s);
        if(!m.matches())return s;
        String body=m.group(3);
        int split=body.lastIndexOf(", ");
        String params=split<0?"":body.substring(0,split);
        String result=split<0?body:body.substring(split+2);
        return (m.group(1)==null?"("+params+")":params+".()")+" -> "+result;
    }
    static String id(FirFunctionSymbol<?> sym){
        var callable=sym.getCallableId();
        if(sym instanceof FirConstructorSymbol)return callable.getClassId().asSingleFqName().asString()+".<init>";
        return callable.asSingleFqName().asString();
    }
    static String key(FirFunctionSymbol<?> sym){
        String receiver=sym.getResolvedReceiverType()==null?"":type(sym.getResolvedReceiverType())+":";
        return receiver+id(sym)+"("+String.join(",",sym.getValueParameterSymbols().stream().map(p->type(p.getResolvedReturnType())).toList())+")";
    }
    static FirFunctionSymbol<?> target(FirReference ref){
        if(ref instanceof FirResolvedNamedReference r && r.getResolvedSymbol() instanceof FirFunctionSymbol<?> f)return f;
        throw new IllegalArgumentException("Unresolved FIR reference "+ref);
    }
    private final Map<PsiElement,String> references = new IdentityHashMap<>();
    String referenceKey(KtCallableReferenceExpression r) { return references.get(r); }
    void index(FirFile file){
        file.accept(new FirVisitor<Void,Void>(){
            public Void visitElement(FirElement e,Void unused){
                var p=psi(e.getSource());
                if(p!=null){
                    if(e instanceof FirRegularClass cls && p instanceof KtClass c){
                        classes.put(c,cls);
                        String owner=cls.getSymbol().getClassId().asSingleFqName().asString();
                        bases.put(owner,cls.getSuperTypeRefs().stream().map(r->type(((FirResolvedTypeRef)r).getConeType())).toList());
                        methods.put(owner,new TreeSet<>());
                        for(var member:cls.getDeclarations())if(member instanceof FirSimpleFunction fn&&fn.getBody()!=null)
                            methods.get(owner).add(key(fn.getSymbol()).substring(owner.length()));
                    }
                    if(e instanceof FirFunction fn && (p instanceof KtNamedFunction || p instanceof KtFunctionLiteral || fn instanceof FirConstructor))
                        functions.put(p,fn);
                    if(e instanceof FirVariable v && p instanceof KtProperty)variables.put(p,v);
                    if(e instanceof FirResolvedTypeRef t && p instanceof KtTypeReference)types.put(p,type(t.getConeType()));
                    if(e instanceof FirQualifiedAccessExpression q && q.getCalleeReference() instanceof FirResolvedNamedReference r){
                        var name=psi(r.getSource());
                        if(p instanceof KtCallableReferenceExpression && r.getResolvedSymbol() instanceof FirFunctionSymbol<?> sym)
                            references.put(p,key(sym));
                        if(r.getResolvedSymbol() instanceof FirPropertySymbol prop && prop.getCallableId()!=null && prop.getCallableId().getClassId()!=null)
                            fields.add(name);
                        if(e instanceof FirFunctionCall call){
                            if(name!=null)calls.put(name,call);
                            if(p instanceof KtCallExpression || p instanceof KtBinaryExpression)calls.put(p,call);
                            if(p instanceof KtQualifiedExpression dot && dot.getSelectorExpression() instanceof KtCallExpression)
                                calls.put(dot.getSelectorExpression(),call);
                        }
                    }
                }
                e.acceptChildren(this,null);return null;
            }
        },null);
    }
    String resolveType(KtTypeReference r){
        var t=types.get(r);
        if(t==null)throw new IllegalArgumentException("Unbound FIR type "+r.getText());
        return t;
    }
    String catchType(KtTypeReference r){
        String t=resolveType(r);
        return t.startsWith("kotlin.")&&t.endsWith("Exception")?"java.lang."+t.substring(7):t;
    }
    String variableType(KtProperty p){return type(variables.get(p).getSymbol().getResolvedReturnType());}
    boolean standardPair(KtBinaryExpression b){return id(target(calls.get(b).getCalleeReference())).equals("kotlin.to");}
    boolean isField(KtNameReferenceExpression r){return fields.contains(r);}
    List<String> lambdaNames(KtLambdaExpression l){
        return functions.get(l.getFunctionLiteral()).getValueParameters().stream().map(p->p.getName().asString()).toList();
    }
    void guard(Map<String,Object> branch,KtWhenEntry e){
        if(e.getGuard()!=null)branch.put("guard",expression(e.getGuard().getExpression()));
    }
    Set<String> hierarchy(String owner){
        var all=new LinkedHashSet<String>();var queue=new ArrayDeque<String>();queue.add(owner);
        while(!queue.isEmpty()){
            var t=queue.remove();
            if(all.add(t))queue.addAll(bases.getOrDefault(t,List.of()));
        }
        return all;
    }
    void bindCall(Map<String,Object> n,KtCallExpression c,KtNameReferenceExpression ref){
        var call=calls.getOrDefault(c,calls.get(ref));
        if(call==null)throw new IllegalArgumentException("No FIR call at "+c.getText());
        var sym=target(call.getCalleeReference());
        var original=functions.get(psi(sym.getSource()));
        String k=original!=null && id(original.getSymbol()).equals(id(sym))?key(original.getSymbol()):key(sym);
        String name=id(sym);
        n.put("name",ref.getText());n.put("target",k);n.put("result",type(call.getConeTypeOrNull()));
        var ownerId=sym.getCallableId().getClassId();
        if(call.getDispatchReceiver()!=null)n.put("receiverType",type(call.getDispatchReceiver().getConeTypeOrNull()));
        if(sym instanceof FirConstructorSymbol){
            n.put("dispatch","new");
            n.put("ancestry",hierarchy(ownerId.asSingleFqName().asString()));
        }else if(name.startsWith("kotlin.Function")&&name.endsWith(".invoke")&&!ref.getText().equals("invoke")){
            n.put("invoke",ref.getReferencedName());
        }else if(ownerId!=null&&bases.containsKey(ownerId.asSingleFqName().asString())){
            String owner=ownerId.asSingleFqName().asString();
            String suffix=k.substring(owner.length());
            if(c.getParent() instanceof KtQualifiedExpression q&&q.getReceiverExpression() instanceof KtSuperExpression)n.put("dispatch","super");
            else if(!"FINAL".equals(String.valueOf(sym.getResolvedStatus().getModality()))){
                var candidates=new TreeMap<String,String>();
                String receiver=call.getDispatchReceiver()==null?owner:type(call.getDispatchReceiver().getConeTypeOrNull()).split("[<?]",2)[0];
                for(String cls:concrete.keySet()){
                    var chain=hierarchy(cls);
                    if(!chain.contains(owner)||(bases.containsKey(receiver)&&!chain.contains(receiver)))continue;
                    for(String base:chain)if(methods.getOrDefault(base,Set.of()).contains(suffix)){
                        candidates.put(cls,base+suffix);break;
                    }
                }
                n.put("dispatch","virtual");n.put("implementations",candidates);n.put("targets",new TreeSet<>(candidates.values()));
                // FIR can synthesize an intersection override on a class with no declaration.
                if(!methods.get(owner).contains(suffix)&&new HashSet<>(candidates.values()).size()==1)
                    n.put("target",candidates.firstEntry().getValue());
            }else n.put("dispatch","direct");
        }
        String shortName=sym.getName().asString();
        if(Set.of("kotlin.let","kotlin.run","kotlin.apply","kotlin.also","kotlin.with").contains(name))n.put("scope",shortName);
        if(name.startsWith("kotlin.collections."))n.put("collection",shortName);
        if(ownerId!=null&&classes.entrySet().stream().anyMatch(entry->entry.getValue().getSymbol().getClassId().equals(ownerId)&&entry.getKey().isData()))
            if(shortName.equals("copy")||shortName.matches("component[0-9]+"))n.put("generated",shortName);
        var order=new ArrayList<Integer>();
        var params=sym.getValueParameterSymbols();
        for(var arg:c.getValueArguments()){
            if(arg.getSpreadElement()!=null)throw new IllegalArgumentException("Unsupported spread");
            int i=order.size();
            if(arg.isNamed()){
                var argName=arg.getArgumentName().getAsName();
                i=-1;
                for(int j=0;j<params.size();j++)if(params.get(j).getName().equals(argName))i=j;
                if(i<0)throw new IllegalArgumentException("Unknown argument "+argName);
            }
            order.add(i);
        }
        n.put("order",order);
    }
    static Object graph(FirFunction fn){
        if(!(fn.getControlFlowGraphReference() instanceof FirControlFlowGraphReferenceImpl ref))return List.of();
        var nodes=ref.getControlFlowGraph().getNodes();
        var ids=new IdentityHashMap<CFGNode<?>,Integer>();
        for(int i=0;i<nodes.size();i++)ids.put(nodes.get(i),i);
        var slots=new IdentityHashMap<Object,Integer>();
        var result=new ArrayList<Object>();
        for(var ins:nodes){
            var info=new LinkedHashMap<String,Object>();result.add(info);
            var e=ins.getFir();var p=psi(e.getSource());
            String op=ins.getClass().getSimpleName().replaceFirst("Node$","");
            info.put("op",op);info.put("firOp",op);
            info.put("next",ins.getFollowingNodes().stream().filter(ids::containsKey).map(ids::get).toList());
            if(p!=null)info.put("at",node("",p).get("start"));
            if(ins.isDead())info.put("dead",true);
            if(op.equals("FunctionCallExit")&&e instanceof FirFunctionCall call){
                var callee=psi(call.getCalleeReference().getSource());
                if(callee instanceof KtNameReferenceExpression&&callee.getParent() instanceof KtCallExpression){
                    info.put("op","Call");info.put("call",callee.getText());
                    info.put("at",node("",callee).get("start"));info.put("end",node("",callee).get("end"));
                }
            }
            Object sym=null;
            if(e instanceof FirVariable v&&op.equals("VariableDeclaration"))sym=v.getSymbol();
            if(e instanceof FirVariableAssignment a){
                var lhs=a.getLValue();
                if(lhs instanceof FirDesugaredAssignmentValueReferenceExpression tmp)lhs=tmp.getExpressionRef().getValue();
                if(lhs instanceof FirQualifiedAccessExpression q&&q.getCalleeReference() instanceof FirResolvedNamedReference r)sym=r.getResolvedSymbol();
            }
            if(e instanceof FirPropertyAccessExpression q&&op.equals("QualifiedAccess")&&q.getCalleeReference() instanceof FirResolvedNamedReference r)sym=r.getResolvedSymbol();
            if(sym instanceof FirVariableSymbol<?> v&&(v.getCallableId()==null||v.getCallableId().getClassId()==null)){
                info.put("op",e instanceof FirPropertyAccessExpression?"ReadValue":"WriteValue");
                info.put("local",v.getName().asString());info.put("slot",slots.computeIfAbsent(v,k->slots.size()));
            }
        }
        return result;
    }
    Map<String,Object> callable(KtDeclaration d,KtClass owner){
        var fn=functions.get(d);
        if(fn==null)throw new IllegalArgumentException("Missing FIR declaration "+d.getText());
        var n=node("function",d);
        var sym=fn.getSymbol();
        boolean ctor=fn instanceof FirConstructor;
        n.put("name",ctor?"<init>":d.getName());n.put("key",key(sym));
        n.put("result",type(sym.getResolvedReturnType()));n.put("cfg",graph(fn));
        if(sym.getResolvedReceiverType()!=null)n.put("receiverType",type(sym.getResolvedReceiverType()));
        var params=new ArrayList<Object>();n.put("params",params);
        for(var v:fn.getValueParameters()){
            var p=(KtParameter)psi(v.getSource());
            if(p.isVarArg())throw new IllegalArgumentException("Unsupported declaration "+p.getText());
            var arg=node("param",p);params.add(arg);
            arg.put("name",p.getName());arg.put("property",p.hasValOrVar());arg.put("type",type(v.getSymbol().getResolvedReturnType()));
            if(p.hasDefaultValue())arg.put("defaultValue",expression(p.getDefaultValue()));
        }
        var body=new ArrayList<Object>();n.put("body",body);
        if(d instanceof KtNamedFunction f){
            n.put("modality",String.valueOf(fn.getStatus().getModality()));
            n.put("suspend",fn.getStatus().isSuspend());
            n.put("external",fn.getStatus().isExternal());n.put("block",f.hasBlockBody());
            if(f.hasBlockBody()&&f.hasBody())f.getBodyBlockExpression().getStatements().forEach(e->body.add(expression(e)));
            else if(f.hasBody())body.add(expression(f.getBodyExpression()));
        }else{
            n.put("block",true);
            var delegated=((FirConstructor)fn).getDelegatedConstructor();
            boolean secondary=d instanceof KtSecondaryConstructor;
            boolean self=secondary&&((KtSecondaryConstructor)d).getDelegationCall().isCallToThis();
            if(delegated!=null){
                var to=target(delegated.getCalleeReference());
                if(!id(to).equals("kotlin.Any.<init>")){
                    KtCallElement call=secondary?((KtSecondaryConstructor)d).getDelegationCall():
                        owner.getSuperTypeListEntries().stream().filter(e->e instanceof KtSuperTypeCallEntry).map(e->(KtCallElement)e).findFirst().orElseThrow();
                    var edge=node("call",call);edge.put("dispatch","delegate");edge.put("name",self?"this":"super");edge.put("target",key(to));
                    edge.put("args",call.getValueArguments().stream().map(a->expression(a.getArgumentExpression())).toList());
                    if(delegated.getArgumentList() instanceof FirResolvedArgumentList args)
                        edge.put("order",args.getMapping().values().stream().map(p->to.getValueParameterSymbols().indexOf(p.getSymbol())).toList());
                    body.add(edge);
                }
            }
            if(!secondary)for(var p:owner.getPrimaryConstructorParameters())if(p.hasValOrVar()){
                var v=node("ref",p);v.put("name",p.getName());body.add(initialize(p,p.getName(),v));
            }
            if(!self)for(var member:owner.getDeclarations()){
                if(member instanceof KtProperty p&&p.hasInitializer())body.add(initialize(p,p.getName(),expression(p.getInitializer())));
                if(member instanceof KtAnonymousInitializer a&&a.getBody() instanceof KtBlockExpression b)b.getStatements().forEach(e->body.add(expression(e)));
            }
            if(d instanceof KtSecondaryConstructor sc&&sc.getBodyExpression()!=null)sc.getBodyExpression().getStatements().forEach(e->body.add(expression(e)));
        }
        return n;
    }
    Object declaration(KtDeclaration d){
        if(d instanceof KtNamedFunction)return callable(d,null);
        if(!(d instanceof KtClass c)||c.isEnum()||c.isAnnotation())throw new IllegalArgumentException("Unsupported declaration "+d.getName());
        var n=node("class",c);
        String owner=classes.get(c).getSymbol().getClassId().asSingleFqName().asString();
        n.put("variance",c.getTypeParameters().stream().map(p->p.getVariance().toString()).toList());
        n.put("parameters",c.getTypeParameters().stream().map(p->p.getName()).toList());
        n.put("name",c.getName());n.put("id",owner);n.put("isInterface",c.isInterface());n.put("data",c.isData());
        n.put("supers",bases.get(owner));n.put("modality",String.valueOf(classes.get(c).getStatus().getModality()));
        var members=new ArrayList<Object>();n.put("members",members);
        if(!c.isInterface()&&c.hasPrimaryConstructor())members.add(callable(c.getPrimaryConstructor()==null?c:c.getPrimaryConstructor(),c));
        for(var m:c.getDeclarations()){
            if(m instanceof KtProperty p&&!p.hasDelegate()&&p.getAccessors().isEmpty()){
                var field=node("field",p);field.put("name",p.getName());field.put("type",variableType(p));members.add(field);
            }else if(!(m instanceof KtAnonymousInitializer))members.add(callable(m,c));
        }
        return n;
    }
    Object lower(List<FirFile> files){
        files.forEach(this::index);
        classes.forEach((c,cls)->{
            if(!c.isInterface()&&!Set.of("ABSTRACT","SEALED").contains(String.valueOf(cls.getStatus().getModality())))
                concrete.put(cls.getSymbol().getClassId().asSingleFqName().asString(),c.getName());
        });
        var output=new TreeMap<String,Object>();
        for(var f:files){
            var file=(KtFile)psi(f.getSource());
            var unit=node("unit",file);unit.put("frontend","k2-fir");
            unit.put("pkg",file.getPackageFqName().asString());
            unit.put("body",file.getDeclarations().stream().map(this::declaration).toList());
            output.put(f.getSourceFile().getPath(),unit);
        }
        return output;
    }
    public static void main(String[] argv){
        var req=new Gson().fromJson(new InputStreamReader(System.in,java.nio.charset.StandardCharsets.UTF_8),Request.class);
        var cp=new ArrayList<>(req.classpath);cp.add(0,Path.of("k2/kotlin-stdlib.jar").toAbsolutePath().toString());
        var flags=new ArrayList<>(List.of("-Xuse-fir-lt=false","-language-version","2.2","-jvm-target","17","-no-stdlib","-no-reflect","-Wextra","-classpath",String.join(File.pathSeparator,cp),"-d",req.output));
        flags.addAll(req.files);
        var compiler=new K2JVMCompiler();var options=compiler.createArguments();
        compiler.parseArguments(flags.toArray(String[]::new),options);
        var root=Disposer.newDisposable();
        var messages=new GroupingMessageCollector(new PrintingMessageCollector(System.err,MessageRenderer.PLAIN_FULL_PATHS,false),false,true);
        try{
            var initial=new ArgumentsPipelineArtifact<>(options,Services.EMPTY,root,messages,compiler.getDefaultPerformanceManager());
            var config=JvmConfigurationPipelinePhase.INSTANCE.executePhase(initial);
            var artifact=JvmFrontendPipelinePhase.INSTANCE.executePhase(config);
            if(artifact==null||messages.hasErrors())throw new IllegalArgumentException("FIR setup failed");
            if(artifact.getDiagnosticCollector().getHasErrors())throw new IllegalArgumentException("FIR diagnostics: "+
                artifact.getDiagnosticCollector().getDiagnostics().stream().map(d->d.getFactory().getName()).distinct().toList());
            var files=artifact.getResult().getOutputs().stream().flatMap(out->out.getFir().stream()).toList();
            System.out.print(new Gson().toJson(new FirFrontend().lower(files)));
        }finally{messages.flush();Disposer.dispose(root);}
    }
}
