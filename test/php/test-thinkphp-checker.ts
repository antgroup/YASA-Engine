import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const RULES = path.resolve(__dirname,'../../resource/example-rule-config/rule_config_thinkphp.json')

// These PHP strings are analyzer inputs only; PHP/framework runtimes are never run.
async function scan(files: Record<string,string>, expected: number, entries = 1) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(),'yasa-thinkphp-'))
  try {
    for (const [file,source] of Object.entries(files)) {
      const filename = path.join(root,file)
      fs.mkdirSync(path.dirname(filename),{recursive:true})
      fs.writeFileSync(filename,source,'utf8')
    }
    Object.assign(Config,{single:false,dumpCG:false,dumpAllCG:false,dumpAST:false,dumpAllAST:false,checkerIds:[],checkerPackIds:[],
      language:undefined,analyzer:undefined,ruleConfigFile:'',reportDir:'',entryPointMode:'BOTH',uastSDKPath:undefined})
    const report=path.join(root,'report')
    const result=await execute(null,[root,'--language','php','--checkerPackIds','taint-flow-thinkphp-default',
      '--ruleConfigFile',RULES,'--report',report,'--workerCount','1'])
    const summary=JSON.parse(fs.readFileSync(path.join(report,'scan_summary.json'),'utf8'))
    const findings=result?.taintflow || []
    assert.strictEqual(summary.entryPointCount,entries,'recognized entrypoints')
    assert.strictEqual(summary.findingCount,expected,'summary finding count')
    assert.strictEqual(findings.length,expected,'returned finding count')
    if (expected) {
      const sarif=JSON.parse(fs.readFileSync(path.join(report,'report.sarif'),'utf8'))
      assert.strictEqual(sarif.runs[0].results.length,expected)
      for (const finding of findings) {
        assert.strictEqual(finding.type,'taint_flow_thinkphp_input')
        assert.strictEqual(finding.entrypoint.framework,'thinkphp')
        assert.strictEqual(finding.trace[0].tag,'SOURCE: ')
        assert.strictEqual(finding.trace[finding.trace.length-1].tag,'SINK: ')
      }
      for (const finding of sarif.runs[0].results) {
        const locations=finding.codeFlows[0].threadFlows[0].locations
        assert.ok(locations.length>=2)
        assert.match(locations[0].location.physicalLocation.region.snippet.text,/SOURCE:/)
        assert.match(locations[locations.length-1].location.physicalLocation.region.snippet.text,/SINK:/)
        assert.ok(finding.locations[0].physicalLocation.region.startLine>=1)
      }
    }
  } finally { fs.rmSync(root,{recursive:true,force:true}) }
}
const controller=(body:string,params='') => `<?php
namespace app\\controller;
use think\\facade\\Db;
use think\\facade\\Request;
use think\\facade\\View;
class Index { public function action(${params}) { ${body} } }
`
const cases:[string,string,number,string?][]=[
  ['zero-parameter input action to Db.query',`$kw=input('get.kw'); Db::query('select * from items where name='.$kw);`,1],
  ['$this request param to whereRaw',`$kw=$this->request->param('kw'); Db::name('items')->whereRaw($kw)->select();`,1],
  ['Request.post to command execution',`system(Request::post('cmd'));`,1],
  ['scalar route parameter to file read',`file_get_contents($file);`,1,'$file'],
  ['dependency-injected Request parameter',`system($request->post('cmd'));`,1,'\\think\\Request $request'],
  ['request helper chaining',`system(request()->post('cmd'));`,1],
  ['Db.execute raw SQL',`Db::execute(input('sql'));`,1],
  ['whereExp expression argument',`Db::name('items')->whereExp('id',input('expr'))->select();`,1],
  ['orderRaw SQL',`Db::name('items')->orderRaw(input('order'))->select();`,1],
  ['fieldRaw SQL',`Db::name('items')->fieldRaw(input('field'))->select();`,1],
  ['having raw SQL',`Db::name('items')->having(input('having'))->select();`,1],
  ['parameterized where is clean',`$id=input('id'); Db::name('user')->where('id',$id)->find();`,0],
  ['intval result is sanitized',`$id=intval(input('id')); Db::query('select * from user where id='.$id);`,0],
  ['integer input filter is sanitized',`Db::query('select * from user where id='.input('id/d'));`,0],
  ['float input filter is sanitized',`Db::query('select * from user where id='.input('id/f'));`,0],
  ['floatval result is sanitized',`Db::query('select * from user where id='.floatval(input('id')));`,0],
  ['addslashes SQL policy',`Db::query('select * from user where name='.addslashes(input('name')));`,0],
  ['HTML escaping for echo',`echo htmlspecialchars(input('name'));`,0],
  ['shell escaping for system',`system(escapeshellarg(input('cmd')));`,0],
  ['basename for filesystem',`file_get_contents(basename(input('file')));`,0],
  ['HTML escaping does not sanitize commands',`system(htmlspecialchars(input('cmd')));`,1],
  ['SQL escaping does not sanitize commands',`system(addslashes(input('cmd')));`,1],
  ['numeric input does not sanitize another input',`$id=input('id/d'); system(input('cmd'));`,1],
  ['sanitizing a copy preserves the original input',`$raw=input('cmd'); $safe=escapeshellarg($raw); system($raw);`,1],
  ['eval code sink',`eval(input('code'));`,1],
  ['assert code sink',`assert(input('code'));`,1],
  ['file write path sink',`file_put_contents(input('file'),'data');`,1],
  ['fopen path sink',`fopen(input('file'),'r');`,1],
  ['unlink path sink',`unlink(input('file'));`,1],
  ['include path sink',`include input('file');`,1],
  ['require path sink',`require input('file');`,1],
  ['unserialize sink',`unserialize(input('data'));`,1],
  ['curl URL propagated to handle',`$ch=curl_init(); curl_setopt($ch,CURLOPT_URL,input('url')); curl_exec($ch);`,1],
  ['echo XSS sink',`echo input('html');`,1],
  ['View.display XSS sink',`View::display(input('html'));`,1],
  ['redirect sink',`redirect(input('url'));`,1],
  ['literal input controls',`Db::query('select 1'); echo 'hello';`,0],
  ['GET superglobal',`system($_GET['cmd']);`,1],
  ['POST superglobal',`system($_POST['cmd']);`,1],
  ['REQUEST superglobal',`system($_REQUEST['cmd']);`,1],
  ['COOKIE superglobal',`system($_COOKIE['cmd']);`,1],
  ['FILES superglobal',`file_get_contents($_FILES['upload']['name']);`,1],
]

describe('ThinkPHP 5/6/8 framework integration',function(){
  this.timeout(120000)
  for(const [name,body,count,params] of cases) it(name,async function(){
    await scan({'app/controller/Index.php':controller(body,params)},count)
  })
  for(const file of ['app/api/controller/Index.php','application/index/controller/Index.php']) it(`controller convention: ${file}`,async function(){
    await scan({[file]:controller(`system(input('cmd'));`)},1)
  })
  it('ThinkPHP5 controller superclass outside conventional directories',async function(){
    await scan({'src/Index.php':`<?php use think\\Controller; class Index extends Controller { public function action(){system(input('cmd'));} }`},1)
  })
  it('app BaseController superclass outside conventional directories',async function(){
    await scan({'src/Index.php':`<?php use app\\BaseController; class Index extends BaseController { public function action(){system(input('cmd'));} }`},1)
  })
  it('Request import identifies an injected controller',async function(){
    await scan({'src/Index.php':`<?php use think\\Request; class Index { public function action(Request $request){system($request->get('cmd'));} }`},1)
  })
  it('Route.post closure',async function(){
    await scan({'route/app.php':`<?php use think\\facade\\Route; Route::post('save',function($cmd){system($cmd);});`},1)
  })
  it('plugin boot application-router closure without collecting service methods',async function(){
    await scan({'app/Service.php':`<?php use think\\Request; class Service { public function register(){
      $this->app->route->post('save',static function(Request $request){system($request->post('cmd'));});
    } public function menu(){return [];} }`},1)
  })
  it('ThinkAdmin Library application-router closure',async function(){
    await scan({'app/admin/route/demo.php':`<?php use think\\admin\\Library; Library::$sapp->route->post('save',static function($cmd){system($cmd);});`},1)
  })
  it('every explicit static routing verb',async function(){
    const verbs=['get','post','put','delete','patch','any','rule']
    const routes=verbs.map((verb,i)=>`Route::${verb}('route${i}',static function($cmd){system($cmd);});`).join('\n')
    await scan({'route/app.php':`<?php use think\\facade\\Route; ${routes}`},verbs.length,verbs.length)
  })
  it('Route.rule explicit controller binding outside conventional paths',async function(){
    await scan({'src/Index.php':`<?php class Index { public function run($file){file_get_contents($file);} }`,
      'route/app.php':`<?php use think\\facade\\Route; Route::rule('read/:file','Index/run','GET');`},1)
  })
  it('aliased facade inputs and sinks',async function(){
    await scan({'app/controller/Index.php':`<?php use think\\facade\\Db as Database; use think\\facade\\Request as R; class Index { public function action(){Database::query(R::get('sql'));} }`},1)
  })
  it('collects only public nonmagic non-lifecycle methods including zero args',async function(){
    await scan({'app/controller/Index.php':`<?php class Index {
      public function action(){system(input('cmd'));}
      protected function helper(){system(input('cmd'));}
      private function internal(){system(input('cmd'));}
      public function __construct(){system(input('cmd'));}
      public function initialize(){system(input('cmd'));}
    }`},1)
  })
  it('unrelated class and Request lookalike are not controller entries',async function(){
    await scan({'src/Utility.php':`<?php class Utility { public function run(){system(Request::post('cmd'));} }`},0,0)
  })
  it('unrelated getter inside a controller is not a request source',async function(){
    await scan({'app/controller/Index.php':controller(`$obj=new Lookup(); system($obj->get('cmd'));`)},0)
  })
  it('every request helper getter is recognized',async function(){
    const getters=['param','get','post','put','delete','request','cookie','header','server','file']
    const methods=getters.map((getter,i)=>`public function action${i}(){ system(request()->${getter}('key')); }`).join('\n')
    await scan({'app/controller/Index.php':`<?php class Index { ${methods} }`},getters.length,getters.length)
  })
})
