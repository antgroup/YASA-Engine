import java.util.*;
import org.jetbrains.kotlin.com.intellij.psi.PsiElement;
import org.jetbrains.kotlin.psi.*;

// Compile the same syntax lowering against each compiler's PSI ABI.
abstract class SourceExpressions {
    abstract String referenceKey(KtCallableReferenceExpression r);
    abstract String resolveType(KtTypeReference r);
    abstract String catchType(KtTypeReference r);
    abstract String variableType(KtProperty p);
    abstract boolean standardPair(KtBinaryExpression b);
    abstract boolean isField(KtNameReferenceExpression r);
    abstract List<String> lambdaNames(KtLambdaExpression l);
    abstract void bindCall(Map<String,Object> n,KtCallExpression c,KtNameReferenceExpression ref);
    void guard(Map<String,Object> branch,KtWhenEntry entry){}
    static Map<String,Object> node(String kind, PsiElement e) {
        var n = new LinkedHashMap<String,Object>();
        var doc = e.getContainingFile().getViewProvider().getDocument();
        var range = e.getTextRange();
        n.put("kind",kind);
        for(String pos : List.of("start","end")) {
            int i = pos.equals("start") ? range.getStartOffset() : range.getEndOffset();
            int line = doc.getLineNumber(i);
            var location=new LinkedHashMap<String,Integer>();
            location.put("line",line+1); location.put("column",i-doc.getLineStartOffset(line)+1);
            n.put(pos,location);
        }
        return n;
    }
    Object initialize(PsiElement source,String field,Object value) {
        var lhs=node("member",source); lhs.put("receiver",node("this",source)); lhs.put("name",field);
        var n=node("binary",source); n.put("op","="); n.put("left",lhs); n.put("right",value);return n;
    }

    Map<String,Object> expression(KtExpression e) {
        if(e instanceof KtParenthesizedExpression p) return expression(p.getExpression());
        if(e instanceof KtBlockExpression b) {
            var n=node("block",b); n.put("body",b.getStatements().stream().map(this::expression).toList());return n;
        }
        if(e instanceof KtIfExpression i) {
            var n=node("if",i); n.put("test",expression(i.getCondition())); n.put("yes",expression(i.getThen()));
            if(i.getElse()!=null)n.put("no",expression(i.getElse())); return n;
        }
        if(e instanceof KtWhenExpression w) {
            var n=node("when",w);
            if(w.getSubjectVariable()!=null) throw new IllegalArgumentException("Unsupported when binding");
            if(w.getSubjectExpression()!=null) n.put("subject",expression(w.getSubjectExpression()));
            var entries=new ArrayList<Object>(); n.put("entries",entries);
            for(var entry:w.getEntries()) {
                var branch=node("case",entry); entries.add(branch);
                if(!entry.isElse()) {
                    var conditions=new ArrayList<Object>(); branch.put("tests",conditions);
                    for(var cond:entry.getConditions()) {
                        if(cond instanceof KtWhenConditionWithExpression x) conditions.add(expression(x.getExpression()));
                        else if(cond instanceof KtWhenConditionIsPattern x) {
                            var test=node("pattern",x); test.put("type",resolveType(x.getTypeReference()));
                            test.put("negated",x.isNegated()); conditions.add(test);
                        } else throw new IllegalArgumentException("Unsupported when condition");
                    }
                }
                guard(branch,entry); branch.put("body",expression(entry.getExpression()));
            }
            return n;
        }
        if(e instanceof KtBinaryExpressionWithTypeRHS cast) {
            var n=node("cast",cast);
            n.put("safe",cast.getOperationReference().getText().equals("as?"));
            n.put("expr",expression(cast.getLeft()));
            n.put("type",resolveType(cast.getRight()));return n;
        }
        if(e instanceof KtIsExpression i) {
            var n=node("is",i); n.put("left",expression(i.getLeftHandSide())); n.put("negated",i.isNegated());
            n.put("type",resolveType(i.getTypeReference()));return n;
        }
        if(e instanceof KtWhileExpressionBase w) {
            var n=node("while",w); n.put("post",w instanceof KtDoWhileExpression);
            n.put("test",expression(w.getCondition()));n.put("body",expression(w.getBody()));return n;
        }
        if(e instanceof KtForExpression f && f.getLoopParameter()!=null) {
            var n=node("for",f);n.put("name",f.getLoopParameter().getName());
            n.put("range",expression(f.getLoopRange())); n.put("body",expression(f.getBody()));return n;
        }
        if(e instanceof KtBreakExpression || e instanceof KtContinueExpression || e instanceof KtReturnExpression) {
            if(((KtExpressionWithLabel)e).getTargetLabel()!=null) throw new IllegalArgumentException("Unsupported labeled jump");
            var n=node(e instanceof KtBreakExpression?"break":e instanceof KtContinueExpression?"continue":"return",e);
            if(e instanceof KtReturnExpression r && r.getReturnedExpression()!=null)n.put("expr",expression(r.getReturnedExpression()));
            return n;
        }
        if(e instanceof KtTryExpression t) {
            var n=node("try",t);n.put("body",expression(t.getTryBlock()));
            var handlers=new ArrayList<Object>(); n.put("handlers",handlers);
            for(var c:t.getCatchClauses()) {
                var h=node("catch",c); h.put("name",c.getCatchParameter().getName());
                h.put("type",catchType(c.getCatchParameter().getTypeReference()));
                h.put("body",expression(c.getCatchBody()));handlers.add(h);
            }
            if(t.getFinallyBlock()!=null)n.put("finally",expression(t.getFinallyBlock().getFinalExpression()));
            return n;
        }
        if(e instanceof KtThrowExpression t) {
            var n=node("throw",e);n.put("expr",expression(t.getThrownExpression()));return n;
        }
        if(e instanceof KtConstantExpression && Set.of("true","false").contains(e.getText())) {
            var n=node("boolean",e); n.put("value",Boolean.valueOf(e.getText()));return n;
        }
        if(e instanceof KtUnaryExpression u) {
            var n=node("unary",u); n.put("op",u.getOperationReference().getText()); n.put("suffix",u instanceof KtPostfixExpression);
            n.put("expr",expression(u.getBaseExpression()));return n;
        }
        if(e instanceof KtBinaryExpression b && !b.getOperationReference().getText().equals("?:")) {
            var n=node("binary",e);n.put("op",b.getOperationReference().getText());
            if("to".equals(b.getOperationReference().getText())) {
                if(!standardPair(b))throw new IllegalArgumentException("Unsupported custom infix");
                n.put("kind","pair");
            }
            n.put("left",expression(b.getLeft()));n.put("right",expression(b.getRight()));return n;
        }
        if(e instanceof KtCallableReferenceExpression r && r.getReceiverExpression()==null) {
            var n=node("ref",r);
            n.put("name",r.getCallableReference().getReferencedName());
            n.put("functionRef",Objects.requireNonNull(referenceKey(r),"Unresolved function reference"));
            return n;
        }
        if(e instanceof KtLambdaExpression l) {

            var n=node("lambda",l);n.put("params",lambdaNames(l));
            n.put("body",expression(l.getBodyExpression()));return n;
        }
        if(e instanceof KtBinaryExpression b && b.getOperationReference().getText().equals("?:")) {
            var n=node("elvis",b);
            n.put("left",expression(b.getLeft())); n.put("right",expression(b.getRight())); return n;
        }
        if(e instanceof KtQualifiedExpression q && q.getSelectorExpression() instanceof KtCallExpression call) {
            var n=expression(call); n.put("receiver",expression(q.getReceiverExpression()));
            n.put("safe",q instanceof KtSafeQualifiedExpression);
            n.put("start",node("receiver",e).get("start"));
            return n;
        }
        if(e instanceof KtDestructuringDeclaration d && d.getInitializer()!=null) {
            var n=node("destructure",d); n.put("init",expression(d.getInitializer()));
            n.put("names",d.getEntries().stream().map(KtDestructuringDeclarationEntry::getName).toList());return n;
        }
        if(e instanceof KtArrayAccessExpression a && a.getIndexExpressions().size()==1) {
            var n=node("index",a);n.put("receiver",expression(a.getArrayExpression()));
            n.put("index",expression(a.getIndexExpressions().get(0)));return n;
        }
        if(e instanceof KtSuperExpression) return node("super",e);
        if(e instanceof KtProperty p && p.isLocal() && p.hasInitializer() && !p.hasDelegate()) {
            var n=node("local",p); n.put("name",p.getName());
            n.put("type",variableType(p)); n.put("init",expression(p.getInitializer())); return n;
        }
        if(e instanceof KtQualifiedExpression q && q.getSelectorExpression() instanceof KtNameReferenceExpression r) {
            var n=node("member",q); n.put("safe",q instanceof KtSafeQualifiedExpression); n.put("receiver",expression(q.getReceiverExpression()));
            n.put("name",r.getReferencedName()); return n;
        }
        if(e instanceof KtThisExpression) return node("this",e);
        if(e instanceof KtConstantExpression && e.getText().equals("null"))return node("null",e);
        if(e instanceof KtCallExpression c && c.getCalleeExpression() instanceof KtNameReferenceExpression ref) {
            var n=node("call",c);
            bindCall(n,c,ref);
            n.put("names",c.getValueArguments().stream().map(a->a.getArgumentName()==null?"":a.getArgumentName().getAsName().asString()).toList());
            n.put("args",c.getValueArguments().stream().map(a -> expression(a.getArgumentExpression())).toList());
            return n;
        }
        if(e instanceof KtNameReferenceExpression r) {
            var n=node("ref",r);
            if(isField(r)) {
                n.put("kind","member"); n.put("receiver",node("this",r));
            }
            n.put("name",r.getReferencedName()); return n;
        }
        if(e instanceof KtStringTemplateExpression s && s.getEntries().length==1 && s.getEntries()[0] instanceof KtLiteralStringTemplateEntry t) {
            var n=node("text",s); n.put("value",t.getText()); return n;
        }
        if(e instanceof KtConstantExpression && e.getText().matches("[0-9]+L?")) {
            var n=node("number",e); n.put("value",Integer.parseInt(e.getText().replace("L",""))); return n;
        }
        if(e instanceof KtStringTemplateExpression s && s.getEntries().length==0) {var n=node("text",s);n.put("value","");return n;}
        throw new IllegalArgumentException("Unsupported Kotlin expression: "+e.getClass().getSimpleName());
    }
}
