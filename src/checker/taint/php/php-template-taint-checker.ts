const PhpDefaultTaintChecker = require('./php-default-taint-checker')

/**
 * PHP 动态模板注入 checker。
 *
 * 覆盖 Twig/Blade 中把用户输入当作模板源码编译执行的场景：
 * - (new Twig\Environment($loader))->createTemplate($input)->render()
 * - Blade::render($input)
 * - Blade::compileString($input)
 *
 * 普通 $twig->render('index.html.twig', ['name' => $_GET['name']]) 的模板名是常量，
 * 用户数据仅作为上下文变量，不会被该 checker 报出。
 */
class PhpTemplateTaintChecker extends PhpDefaultTaintChecker {
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_php_template_input')
  }
}

module.exports = PhpTemplateTaintChecker
