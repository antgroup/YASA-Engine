const PythonDefaultTaintChecker = require('./python-default-taint-checker')

/**
 * Python 动态模板注入 checker。
 *
 * 覆盖 Flask/Jinja2/Mako 中把用户输入当作模板源码或模板表达式执行的场景：
 * - flask.render_template_string(user_input)
 * - jinja2.Template(user_input).render(...)
 * - mako.template.Template(user_input).render(...)
 *
 * 普通 render_template('index.html', name=request.args['name']) 中的模板名是常量、
 * 用户数据只作为上下文传入，不应被该 checker 报出。
 */
class PythonTemplateTaintChecker extends PythonDefaultTaintChecker {
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_template_input')
  }
}

module.exports = PythonTemplateTaintChecker
