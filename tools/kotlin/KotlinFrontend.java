import com.google.gson.Gson;
import java.io.File;
import java.util.*;
import org.jetbrains.kotlin.cli.common.CLIConfigurationKeys;
import org.jetbrains.kotlin.cli.common.config.ContentRootsKt;
import org.jetbrains.kotlin.cli.common.messages.*;
import org.jetbrains.kotlin.cli.jvm.compiler.*;
import org.jetbrains.kotlin.cli.jvm.config.JvmContentRootsKt;
import org.jetbrains.kotlin.com.intellij.openapi.util.Disposer;
import org.jetbrains.kotlin.com.intellij.psi.PsiElement;
import org.jetbrains.kotlin.config.*;
import org.jetbrains.kotlin.descriptors.*;
import org.jetbrains.kotlin.psi.*;
import org.jetbrains.kotlin.resolve.BindingContext;
import org.jetbrains.kotlin.resolve.DelegatingBindingTrace;
import org.jetbrains.kotlin.resolve.BindingTraceFilter;
import org.jetbrains.kotlin.cfg.ControlFlowProcessor;
import org.jetbrains.kotlin.cfg.pseudocode.instructions.eval.AccessTarget;
import org.jetbrains.kotlin.cfg.pseudocode.instructions.eval.AccessValueInstruction;
import org.jetbrains.kotlin.cfg.pseudocode.instructions.KtElementInstruction;
import org.jetbrains.kotlin.cfg.pseudocode.instructions.jumps.ConditionalJumpInstruction;
import org.jetbrains.kotlin.resolve.DescriptorUtils;
import org.jetbrains.kotlin.renderer.DescriptorRenderer;

// Only analyze source. No Gradle, annotation processing, plugins or code generation.
public final class KotlinFrontend extends SourceExpressions {
    private final BindingContext ctx;
    KotlinFrontend(BindingContext ctx) { this.ctx = ctx; }

    private final List<ClassDescriptor> classes = new ArrayList<>();

    static String name(DeclarationDescriptor d) { return DescriptorUtils.getFqNameSafe(d).asString(); }

    static String type(org.jetbrains.kotlin.types.KotlinType t) {
        return DescriptorRenderer.FQ_NAMES_IN_TYPES.renderType(t);
    }
    static String key(FunctionDescriptor f) {
        String receiver = f.getExtensionReceiverParameter() == null ? "" : type(f.getExtensionReceiverParameter().getType()) + ":";
        String id = f instanceof ConstructorDescriptor ? name(f.getContainingDeclaration()) + ".<init>" : name(f);
        return receiver + id + "(" +
            String.join(",", f.getValueParameters().stream().map(p -> type(p.getType())).toList()) + ")";
    }

    // A fake override may list an abstract declaration before its concrete implementation.
    static FunctionDescriptor implementation(FunctionDescriptor f) {
        if (f.getKind().isReal() || f.getModality()==Modality.ABSTRACT)
            return DescriptorUtils.unwrapFakeOverride(f).getOriginal();
        var inherited=new LinkedHashSet<FunctionDescriptor>();
        for (var parent : f.getOverriddenDescriptors())
            if (parent.getModality()!=Modality.ABSTRACT) inherited.add(implementation(parent));
        var best=org.jetbrains.kotlin.resolve.OverridingUtil.filterOutOverridden(inherited);
        if (best.size()!=1) throw new IllegalArgumentException("Ambiguous inherited implementation: "+key(f));
        return best.iterator().next();
    }

    // Closed-world class hierarchy analysis. Match Kotlin override descriptors, never method spellings alone.
    void bind(Map<String,Object> n, KtCallExpression call, FunctionDescriptor f) {
        var base=implementation(f);
        n.put("target",key(base));
        if(f instanceof ConstructorDescriptor ctor) {
            n.put("dispatch","new");
            var classifier=ctor.getConstructedClass();
            var ancestors=new TreeSet<String>();
            ancestors.add(name(classifier));
            for(var t:org.jetbrains.kotlin.types.TypeUtils.getAllSupertypes(classifier.getDefaultType()))
                if(t.getConstructor().getDeclarationDescriptor() instanceof ClassDescriptor c) ancestors.add(name(c));
            n.put("ancestry",ancestors);
            return;
        }
        if(!(f.getContainingDeclaration() instanceof ClassDescriptor owner)) return;
        if(call.getParent() instanceof KtQualifiedExpression q && q.getReceiverExpression() instanceof KtSuperExpression) {
            n.put("dispatch","super"); return;
        }
        if(f.getModality()==Modality.FINAL) { n.put("dispatch","direct"); return; }
        var resolved=org.jetbrains.kotlin.resolve.calls.callUtil.CallUtilKt.getResolvedCall((KtElement)call,ctx);
        var receiver=resolved==null ? null : resolved.getDispatchReceiver();
        if(receiver!=null && receiver.getType().getConstructor().getDeclarationDescriptor() instanceof ClassDescriptor r)
            owner=r;
        var targets=new TreeSet<String>();
        var dispatch=new TreeMap<String,String>();
        for(var c:classes) {
            if(c.getModality()==Modality.ABSTRACT || c.getModality()==Modality.SEALED || !DescriptorUtils.isSubclass(c,owner)) continue;
            var candidates=c.getUnsubstitutedMemberScope().getContributedFunctions(f.getName(),
                org.jetbrains.kotlin.incremental.components.NoLookupLocation.FROM_BACKEND);
            for(var candidate:candidates) {
                if(candidate.getModality()==Modality.ABSTRACT) continue;
                if(candidate.getOriginal().equals(f.getOriginal()) ||
                    DescriptorUtils.getAllOverriddenDescriptors(candidate).stream().anyMatch(d->d.getOriginal().equals(f.getOriginal())))
                    {
                    String id=key(implementation(candidate));
                    targets.add(id); dispatch.put(name(c),id);
                }
            }
        }
        n.put("implementations",dispatch); n.put("dispatch","virtual"); n.put("targets",targets); n.put("receiverClass",name(owner));
    }

    // Use an isolated compiler trace. Replaying control flow must not mutate symbol bindings.
    Object cfg(KtElement origin) {
        var trace=new DelegatingBindingTrace(ctx,"YASA",origin,new BindingTraceFilter(true),false);
        var code=new ControlFlowProcessor(trace,LanguageVersionSettingsImpl.DEFAULT).generatePseudocode(origin);
        var instructions=code.getInstructionsIncludingDeadCode();
        var ids=new IdentityHashMap<Object,Integer>();
        for(int i=0;i<instructions.size();i++) ids.put(instructions.get(i),i);
        var bindings=new IdentityHashMap<DeclarationDescriptor,Integer>();
        var nodes=new ArrayList<Object>();
        for(var ins:instructions) {
            var info=new LinkedHashMap<String,Object>();
            info.put("op",ins.getClass().getSimpleName().replace("Instruction",""));
            info.put("next",ins.getNextInstructions().stream().map(ids::get).filter(Objects::nonNull).toList());
            if(ins instanceof KtElementInstruction k) info.put("at",node("",k.getElement()).get("start"));
            if(ins instanceof org.jetbrains.kotlin.cfg.pseudocode.instructions.eval.CallInstruction op &&
                op.getElement() instanceof KtCallExpression call && call.getCalleeExpression()!=null) {
                var callee=call.getCalleeExpression();
                info.put("call",callee.getText()); info.put("at",node("",callee).get("start")); info.put("end",node("",callee).get("end"));
            }
            if(ins instanceof AccessValueInstruction access) {
                var target=access.getTarget();
                DeclarationDescriptor variable=null;
                if(target instanceof AccessTarget.Declaration d) variable=d.getDescriptor();
                if(target instanceof AccessTarget.Call c) variable=c.getResolvedCall().getResultingDescriptor();
                if(variable instanceof VariableDescriptor && !(variable instanceof PropertyDescriptor)) {
                    int slot=bindings.computeIfAbsent(variable.getOriginal(),k->bindings.size());
                    info.put("local",variable.getName().asString()); info.put("slot",slot);
                }
            }
            if(ins.getDead()) info.put("dead",true);
            if(ins instanceof ConditionalJumpInstruction jump) {
                info.put("yes",ids.get(jump.getNextOnTrue())); info.put("no",ids.get(jump.getNextOnFalse()));
            }
            nodes.add(info);
        }
        return nodes;
    }

    String resolveType(KtTypeReference r){return type(ctx.get(BindingContext.TYPE,r));}
    String catchType(KtTypeReference r){return name(ctx.get(BindingContext.TYPE,r).getConstructor().getDeclarationDescriptor());}
    String variableType(KtProperty p){return type(((VariableDescriptor)ctx.get(BindingContext.DECLARATION_TO_DESCRIPTOR,p)).getType());}
    boolean standardPair(KtBinaryExpression b){
        var ref=ctx.get(BindingContext.REFERENCE_TARGET,b.getOperationReference());
        return ref!=null&&name(ref).equals("kotlin.to");
    }
    boolean isField(KtNameReferenceExpression r){
        return ctx.get(BindingContext.REFERENCE_TARGET,r) instanceof PropertyDescriptor prop && prop.getContainingDeclaration() instanceof ClassDescriptor;
    }
    String referenceKey(KtCallableReferenceExpression r){
        var target=ctx.get(BindingContext.REFERENCE_TARGET,r.getCallableReference());
        return target instanceof FunctionDescriptor f?key(f):null;
    }
    List<String> lambdaNames(KtLambdaExpression l){
        var desc=ctx.get(BindingContext.FUNCTION,l.getFunctionLiteral());
        return desc.getValueParameters().stream().map(v->v.getName().asString()).toList();
    }
    void bindCall(Map<String,Object> n,KtCallExpression c,KtNameReferenceExpression ref){
            var resolved=org.jetbrains.kotlin.resolve.calls.callUtil.CallUtilKt.getResolvedCall((KtElement)c,ctx);
            if(resolved==null || !(resolved.getResultingDescriptor() instanceof FunctionDescriptor f))
                throw new IllegalArgumentException("Unresolved call "+ref.getText());
            n.put("name",ref.getText());
            bind(n,c,f);
            if(resolved instanceof org.jetbrains.kotlin.resolve.calls.model.VariableAsFunctionResolvedCall)
                n.put("invoke",ref.getReferencedName());
            if(Set.of("kotlin.let","kotlin.run","kotlin.apply","kotlin.also","kotlin.with").contains(name(f))) n.put("scope",f.getName().asString());
            if(name(f).startsWith("kotlin.collections."))n.put("collection",f.getName().asString());
            if(f.getKind()==CallableMemberDescriptor.Kind.SYNTHESIZED && f.getContainingDeclaration() instanceof ClassDescriptor cls && cls.isData())
                n.put("generated",f.getName().asString());
            var bindings=new TreeMap<String,String>();
            resolved.getTypeArguments().forEach((param,t)->bindings.put(param.getName().asString(),type(t)));
            n.put("bindings",bindings);
            n.put("result",type(f.getReturnType()));
            var order=new ArrayList<Integer>();
            for(var argument:c.getValueArguments()){
                if(argument.getSpreadElement()!=null)throw new IllegalArgumentException("Unsupported spread argument");
                if(!(resolved.getArgumentMapping(argument) instanceof org.jetbrains.kotlin.resolve.calls.model.ArgumentMatch match))
                    throw new IllegalArgumentException("Unbound argument");
                order.add(match.getValueParameter().getIndex());
            }
            n.put("order",order);
    }
    Map<String,Object> generics(List<? extends TypeParameterDescriptor> params) {
        var result=new LinkedHashMap<String,Object>();
        for(var param:params) result.put(param.getName().asString(),param.getUpperBounds().stream().map(KotlinFrontend::type).toList());
        return result;
    }
    Map<String,Object> function(KtDeclaration declaration) {
        if(!(declaration instanceof KtNamedFunction f) ||
            f.getValueParameters().stream().anyMatch(KtParameter::isVarArg))
            throw new IllegalArgumentException("Unsupported declaration: "+declaration.getName());
        var desc=(FunctionDescriptor)ctx.get(BindingContext.DECLARATION_TO_DESCRIPTOR,f);
        var n=node("function",f); n.put("generic",generics(desc.getTypeParameters())); n.put("name",f.getName()); n.put("key",key(desc));n.put("result",type(desc.getReturnType()));
        if(desc.getExtensionReceiverParameter()!=null) n.put("receiverType",type(desc.getExtensionReceiverParameter().getType()));
        var params=new ArrayList<Object>();
        for(var p:f.getValueParameters()){
            var arg=node("param",p); if(p.hasDefaultValue())arg.put("defaultValue",expression(p.getDefaultValue()));arg.put("name",p.getName());arg.put("type",type(desc.getValueParameters().get(params.size()).getType()));params.add(arg);
        }
        n.put("params",params);
        n.put("modality",desc.getModality().name());
        n.put("suspend",desc.isSuspend());
        n.put("overrides",desc.getOverriddenDescriptors().stream().map(d->key(implementation(d))).sorted().toList());
        n.put("block",f.hasBlockBody());
        if(!f.hasBody()) { n.put("external",desc.isExternal()); n.put("body",List.of()); return n; }
        n.put("cfg",cfg(f));
        n.put("body",f.hasBlockBody()?f.getBodyBlockExpression().getStatements().stream().map(this::expression).toList():List.of(expression(f.getBodyExpression())));
        return n;
    }
    Map<String,Object> constructor(KtClass c, ConstructorDescriptor d, KtSecondaryConstructor secondary) {
        PsiElement source=secondary!=null ? secondary : c.getPrimaryConstructor()!=null ? c.getPrimaryConstructor() : c;
        var graph=cfg(secondary!=null?secondary:c);
        var n=node("function",source);
        n.put("cfg",graph);
        n.put("name","<init>"); n.put("key",key(d)); n.put("block",true); n.put("result",name(d.getContainingDeclaration()));
        var params=new ArrayList<Object>();
        for(var p:secondary==null ? c.getPrimaryConstructorParameters() : secondary.getValueParameters()) {
            if(p.isVarArg()) throw new IllegalArgumentException("Unsupported constructor parameter");
            var arg=node("param",p); if(p.hasDefaultValue())arg.put("defaultValue",expression(p.getDefaultValue())); arg.put("name",p.getName()); arg.put("property",p.hasValOrVar());
            arg.put("type",type(d.getValueParameters().get(params.size()).getType())); params.add(arg);
        }
        n.put("params",params);
        var body=new ArrayList<Object>(); n.put("body",body);
        var resolved=ctx.get(BindingContext.CONSTRUCTOR_RESOLVED_DELEGATION_CALL,d);
        boolean toThis=secondary!=null && secondary.getDelegationCall().isCallToThis();
        if(resolved!=null) {
            var target=resolved.getResultingDescriptor();
            var call=resolved.getCall();
            var edge=node("call",call.getCallElement());
            edge.put("dispatch","delegate"); edge.put("name",toThis?"this":"super"); edge.put("target",key(target));
            var order=new ArrayList<Integer>();
            for(var arg:call.getValueArguments()) {
                if(!(resolved.getArgumentMapping(arg) instanceof org.jetbrains.kotlin.resolve.calls.model.ArgumentMatch match))
                    throw new IllegalArgumentException("Unbound delegated argument");
                order.add(match.getValueParameter().getIndex());
            }
            edge.put("order",order);
            edge.put("args",call.getValueArguments().stream().map(a->expression(a.getArgumentExpression())).toList());
            if(!name(target.getContainingDeclaration()).equals("kotlin.Any")) body.add(edge);
        }
        if(secondary==null) for(var param:c.getPrimaryConstructorParameters()) {
            if(param.hasValOrVar()) {
                var value=node("ref",param); value.put("name",param.getName());
                body.add(initialize(param,param.getName(),value));
            }
        }
        if(!toThis) for(var member:c.getDeclarations()) {
            if(member instanceof KtAnonymousInitializer init && init.getBody() instanceof KtBlockExpression b)
                b.getStatements().forEach(e->body.add(expression(e)));
            if(member instanceof KtProperty property && property.hasInitializer()) body.add(initialize(property,property.getName(),expression(property.getInitializer())));
        }
        if(secondary!=null && secondary.getBodyExpression()!=null)
            secondary.getBodyExpression().getStatements().forEach(e->body.add(expression(e)));
        return n;
    }

    Map<String,Object> declaration(KtDeclaration declaration) {
        if(!(declaration instanceof KtClass c)) return function(declaration);
        if(c.isEnum() || c.isAnnotation() ||
            c.getSuperTypeListEntries().stream().anyMatch(e->e instanceof KtDelegatedSuperTypeEntry))
            throw new IllegalArgumentException("Unsupported declaration: "+c.getName());
        var desc=ctx.get(BindingContext.CLASS,c);
        var n=node("class",c); n.put("generic",generics(desc.getDeclaredTypeParameters())); n.put("name",c.getName()); n.put("id",name(desc));
        n.put("data",c.isData()); n.put("isInterface",c.isInterface()); n.put("modality",desc.getModality().name());
        n.put("supers",desc.getTypeConstructor().getSupertypes().stream().map(KotlinFrontend::type).toList());
        var members=new ArrayList<Object>(); n.put("members",members);
        var primary=desc.getUnsubstitutedPrimaryConstructor();
        if(primary!=null) members.add(constructor(c,primary,null));
        for(var m:c.getDeclarations()) {
            if(m instanceof KtSecondaryConstructor secondary)
                members.add(constructor(c,(ConstructorDescriptor)ctx.get(BindingContext.DECLARATION_TO_DESCRIPTOR,secondary),secondary));
            else if(m instanceof KtProperty property && !property.hasDelegate() && property.getAccessors().isEmpty()) {
                var field=node("field",property); field.put("name",property.getName());
                field.put("type",type(((VariableDescriptor)ctx.get(BindingContext.DECLARATION_TO_DESCRIPTOR,property)).getType()));
                members.add(field);
            } else if(!(m instanceof KtAnonymousInitializer)) members.add(function(m));
        }
        return n;
    }

    record Request(List<String> files,List<String> classpath) {}
    public static void main(String[] args) {
        var request=new Gson().fromJson(new java.io.InputStreamReader(System.in,java.nio.charset.StandardCharsets.UTF_8),Request.class);
        var disposable=Disposer.newDisposable();
        try {
            var config=new CompilerConfiguration();
            config.put(CommonConfigurationKeys.MODULE_NAME,"yasa-demo");
            config.put(CLIConfigurationKeys.MESSAGE_COLLECTOR_KEY,new PrintingMessageCollector(System.err, MessageRenderer.PLAIN_FULL_PATHS,false));
            config.put(JVMConfigurationKeys.JDK_HOME,new File(System.getProperty("java.home")));
            JvmContentRootsKt.configureJdkClasspathRoots(config);
            JvmContentRootsKt.addJvmClasspathRoot(config,new File("lib/kotlin-stdlib.jar"));
            for(String entry:request.classpath)JvmContentRootsKt.addJvmClasspathRoot(config,new File(entry));
            for(String file:request.files)ContentRootsKt.addKotlinSourceRoot(config,file);
            var env=KotlinCoreEnvironment.createForProduction(disposable,config,EnvironmentConfigFiles.JVM_CONFIG_FILES);
            var result=KotlinToJVMBytecodeCompiler.INSTANCE.analyze(env);
            if(result==null||result.isError())throw new IllegalArgumentException("Kotlin semantic analysis failed");
            var parser=new KotlinFrontend(result.getBindingContext());
            for(var file:env.getSourceFiles()) for(var decl:file.getDeclarations())
                if(decl instanceof KtClass c) parser.classes.add(parser.ctx.get(BindingContext.CLASS,c));
            var output=new TreeMap<String,Object>();
            for(var file:env.getSourceFiles()){
                var unit=node("unit",file); unit.put("pkg",file.getPackageFqName().asString());
                unit.put("body",file.getDeclarations().stream().map(parser::declaration).toList());
                output.put(file.getVirtualFilePath(),unit);
            }
            System.out.println(new Gson().toJson(output));
        } finally { Disposer.dispose(disposable); }
    }
}
