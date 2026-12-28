import { describe, it, afterEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const config = require('../../src/config')
const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const FullCallGraphFileEntryPoint = require('../../src/checker/common/full-callgraph-file-entrypoint')

interface FindingLike {
  type?: string
  subtype?: string
  sinkRule?: string
  sinkAttribute?: string[]
  ruleName?: string
  line?: number
  trace?: Array<{ tag?: string; affectedNodeName?: string; line?: number | number[] }>
}

const tempDirs: string[] = []

function makeTempJavaProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-xxe-'))
  tempDirs.push(dir)
  for (const [relPath, content] of Object.entries(files)) {
    const fullPath = path.join(dir, relPath)
    fs.mkdirSync(path.dirname(fullPath), { recursive: true })
    fs.writeFileSync(fullPath, content, 'utf8')
  }
  return dir
}

async function analyzeJavaXxe(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<FindingLike[]> {
  const dir = makeTempJavaProject(files)
  const prevRuleConfigFile = config.ruleConfigFile
  const prevCheckerIds = config.checkerIds
  const prevCheckerPackIds = config.checkerPackIds
  const prevLanguage = config.language
  const prevMaindirPrefix = config.maindirPrefix
  const prevEntryPointMode = config.entryPointMode

  try {
    config.ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java.json')
    config.checkerIds = options?.checkerIds ?? ['java_xxe_config_checker']
    config.checkerPackIds = options?.checkerPackIds ?? []
    config.language = 'java'
    config.maindirPrefix = dir
    config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new JavaAnalyzer({
      ...config,
      language: 'java',
      checkerIds: config.checkerIds,
      checkerPackIds: config.checkerPackIds,
      examineIssues: true,
      mode: { intra: true },
      sanity: true,
    })

    await analyzer.analyzeProject(dir)
    const allFindings = analyzer.getCheckerManager().getResultManager().getFindings()
    const taintFlows = (allFindings?.taintflow ?? []) as FindingLike[]
    return taintFlows.filter((f) => f.type === 'java_xxe_config_checker')
  } finally {
    config.ruleConfigFile = prevRuleConfigFile
    config.checkerIds = prevCheckerIds
    config.checkerPackIds = prevCheckerPackIds
    config.language = prevLanguage
    config.maindirPrefix = prevMaindirPrefix
    config.entryPointMode = prevEntryPointMode
  }
}

describe('java-xxe-config-checker 端到端测试 (real Java AST + JavaAnalyzer)', function () {
  this.timeout(120000)

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('正例1: 未加固 DocumentBuilderFactory.newInstance().newDocumentBuilder().parse() 应检出 CWE-611', async () => {
    const code = `package com.example;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class DomUnsafe {
    public void parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = dbf.newDocumentBuilder();
        builder.parse(in);
    }
}
`
    const findings = await analyzeJavaXxe({ 'DomUnsafe.java': code })
    assert.strictEqual(findings.length, 1, `期望检出 1 条 XXE，实际 ${findings.length}`)
    assert.strictEqual(findings[0].sinkRule, 'javax.xml.parsers.DocumentBuilder.parse')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-611'))
  })

  it('负例1: DocumentBuilderFactory 启用 disallow-doctype-decl=true 应 0 误报', async () => {
    const code = `package com.example;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class DomSafe {
    public void parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = dbf.newDocumentBuilder();
        builder.parse(in);
    }
}
`
    const findings = await analyzeJavaXxe({ 'DomSafe.java': code })
    assert.strictEqual(findings.length, 0, `已禁用 DOCTYPE 应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('正例2: DocumentBuilderFactory 仅设 FEATURE_SECURE_PROCESSING=true 未限制 ACCESS_EXTERNAL_DTD 仍应检出', async () => {
    const code = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class DomPartial {
    public void parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.newDocumentBuilder().parse(in);
    }
}
`
    const findings = await analyzeJavaXxe({ 'DomPartial.java': code })
    assert.strictEqual(findings.length, 1, `仅设 FEATURE_SECURE_PROCESSING 不足以防御 XXE，应检出 1 条，实际 ${findings.length}`)
  })

  it('负例2: DocumentBuilderFactory 组合设置 FEATURE_SECURE_PROCESSING=true 与 ACCESS_EXTERNAL_DTD="" 应 0 误报', async () => {
    const code = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class DomSecureCombo {
    public void parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        dbf.newDocumentBuilder().parse(in);
    }
}
`
    const findings = await analyzeJavaXxe({ 'DomSecureCombo.java': code })
    assert.strictEqual(findings.length, 0, `组合加固应 0 误报，实际 ${findings.length}`)
  })

  it('正例3 & 负例3: SAXParserFactory 未加固检出 XXE，禁用外部通用与参数实体后 0 误报', async () => {
    const unsafeCode = `package com.example;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.helpers.DefaultHandler;
import java.io.InputStream;

public class SaxUnsafe {
    public void run(InputStream in) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser parser = spf.newSAXParser();
        parser.parse(in, new DefaultHandler());
    }
}
`
    const safeCode = `package com.example;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.helpers.DefaultHandler;
import java.io.InputStream;

public class SaxSafe {
    public void run(InputStream in) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        SAXParser parser = spf.newSAXParser();
        parser.parse(in, new DefaultHandler());
    }
}
`
    const unsafeFindings = await analyzeJavaXxe({ 'SaxUnsafe.java': unsafeCode })
    assert.strictEqual(unsafeFindings.length, 1, `SAXParser 未加固应检出 1 条，实际 ${unsafeFindings.length}`)
    assert.strictEqual(unsafeFindings[0].sinkRule, 'javax.xml.parsers.SAXParser.parse')

    const safeFindings = await analyzeJavaXxe({ 'SaxSafe.java': safeCode })
    assert.strictEqual(safeFindings.length, 0, `SAXParser 加固后应 0 误报，实际 ${safeFindings.length}`)
  })

  it('正例4 & 负例4: XMLInputFactory 未加固检出 XXE，设置 SUPPORT_DTD=false 后 0 误报', async () => {
    const unsafeCode = `package com.example;
import javax.xml.stream.XMLInputFactory;
import java.io.StringReader;

public class StaxUnsafe {
    public void readXml(String xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.createXMLStreamReader(new StringReader(xml));
    }
}
`
    const safeCode = `package com.example;
import javax.xml.stream.XMLInputFactory;
import java.io.StringReader;

public class StaxSafe {
    public void readXml(String xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.createXMLStreamReader(new StringReader(xml));
    }
}
`
    const unsafeFindings = await analyzeJavaXxe({ 'StaxUnsafe.java': unsafeCode })
    assert.strictEqual(unsafeFindings.length, 1, `XMLInputFactory 未加固应检出 1 条，实际 ${unsafeFindings.length}`)
    assert.strictEqual(unsafeFindings[0].sinkRule, 'javax.xml.stream.XMLInputFactory.createXMLStreamReader')

    const safeFindings = await analyzeJavaXxe({ 'StaxSafe.java': safeCode })
    assert.strictEqual(safeFindings.length, 0, `XMLInputFactory 加固后应 0 误报，实际 ${safeFindings.length}`)
  })

  it('正例5 & 负例5: TransformerFactory 未加固检出 XXE，限制 ACCESS_EXTERNAL_DTD 与 STYLESHEET 后 0 误报', async () => {
    const unsafeCode = `package com.example;
import javax.xml.transform.Source;
import javax.xml.transform.Result;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;

public class TransformUnsafe {
    public void convert(Source src, Result res) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer transformer = tf.newTransformer();
        transformer.transform(src, res);
    }
}
`
    const safeCode = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.transform.Source;
import javax.xml.transform.Result;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;

public class TransformSafe {
    public void convert(Source src, Result res) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        Transformer transformer = tf.newTransformer();
        transformer.transform(src, res);
    }
}
`
    const unsafeFindings = await analyzeJavaXxe({ 'TransformUnsafe.java': unsafeCode })
    assert.strictEqual(unsafeFindings.length, 1, `TransformerFactory 未加固应检出 1 条，实际 ${unsafeFindings.length}`)
    assert.strictEqual(unsafeFindings[0].sinkRule, 'javax.xml.transform.Transformer.transform')

    const safeFindings = await analyzeJavaXxe({ 'TransformSafe.java': safeCode })
    assert.strictEqual(safeFindings.length, 0, `TransformerFactory 加固后应 0 误报，实际 ${safeFindings.length}`)
  })

  it('正例6 & 负例6: SchemaFactory 未加固 validate 检出 XXE，限制 ACCESS_EXTERNAL_DTD 与 SCHEMA 后 0 误报', async () => {
    const unsafeCode = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.transform.Source;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;

public class SchemaUnsafe {
    public void check(Source xml) throws Exception {
        SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        Schema schema = sf.newSchema();
        Validator validator = schema.newValidator();
        validator.validate(xml);
    }
}
`
    const safeCode = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.transform.Source;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;

public class SchemaSafe {
    public void check(Source xml) throws Exception {
        SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        Schema schema = sf.newSchema();
        Validator validator = schema.newValidator();
        validator.validate(xml);
    }
}
`
    const unsafeFindings = await analyzeJavaXxe({ 'SchemaUnsafe.java': unsafeCode })
    assert.strictEqual(unsafeFindings.length, 1, `SchemaFactory 未加固应检出 1 条，实际 ${unsafeFindings.length}`)
    assert.strictEqual(unsafeFindings[0].sinkRule, 'javax.xml.validation.Validator.validate')

    const safeFindings = await analyzeJavaXxe({ 'SchemaSafe.java': safeCode })
    assert.strictEqual(safeFindings.length, 0, `SchemaFactory 加固后应 0 误报，实际 ${safeFindings.length}`)
  })

  it('状态隔离: 同方法内两个独立 DocumentBuilderFactory 实例互不干扰，仅报未加固实例', async () => {
    const code = `package com.example;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class DualFactoryIsolation {
    public void parseBoth(InputStream in) throws Exception {
        DocumentBuilderFactory safeFactory = DocumentBuilderFactory.newInstance();
        safeFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder safeBuilder = safeFactory.newDocumentBuilder();
        safeBuilder.parse(in);

        DocumentBuilderFactory unsafeFactory = DocumentBuilderFactory.newInstance();
        DocumentBuilder unsafeBuilder = unsafeFactory.newDocumentBuilder();
        unsafeBuilder.parse(in);
    }
}
`
    const findings = await analyzeJavaXxe({ 'DualFactoryIsolation.java': code })
    assert.strictEqual(findings.length, 1, `仅未加固实例应产生 1 条 finding，实际 ${findings.length}`)
    assert.strictEqual(findings[0].line, 15, `告警行号应精准落在第 15 行 unsafeBuilder.parse，实际 ${findings[0].line}`)
  })

  it('跨方法状态传播: helper 方法返回已加固工厂 0 误报，返回未加固工厂准确检出', async () => {
    const code = `package com.example;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class CrossMethodFactory {
    private DocumentBuilderFactory makeSafeFactory() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf;
    }

    private DocumentBuilderFactory makeUnsafeFactory() {
        return DocumentBuilderFactory.newInstance();
    }

    public void run(InputStream in) throws Exception {
        makeSafeFactory().newDocumentBuilder().parse(in);
        makeUnsafeFactory().newDocumentBuilder().parse(in);
    }
}
`
    const findings = await analyzeJavaXxe({ 'CrossMethodFactory.java': code })
    assert.strictEqual(findings.length, 1, `跨方法仅未加固工厂应报 1 条，实际 ${findings.length}`)
    assert.strictEqual(findings[0].line, 18, `应精准命中第 18 行 makeUnsafeFactory()，实际 ${findings[0].line}`)
  })

  it('高危污点分级: 污点输入流入未加固解析器报 High/TaintedInput，流入已加固解析器 0 误报', async () => {
    const code = `package com.example;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;

public class TaintedXxeApp {
    public static void main(String[] args) throws Exception {
        String userXml = args[0];

        DocumentBuilderFactory safeDbf = DocumentBuilderFactory.newInstance();
        safeDbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        safeDbf.newDocumentBuilder().parse(new ByteArrayInputStream(userXml.getBytes()));

        DocumentBuilderFactory unsafeDbf = DocumentBuilderFactory.newInstance();
        unsafeDbf.newDocumentBuilder().parse(new ByteArrayInputStream(userXml.getBytes()));
    }
}
`
    const findings = await analyzeJavaXxe({ 'TaintedXxeApp.java': code })
    assert.strictEqual(findings.length, 1, `仅未加固污点调用应产生 1 条 finding，实际 ${findings.length}`)
    assert.strictEqual(findings[0].subtype, 'XXE_TAINTED_HIGH', `应标记为高危污点 XXE_TAINTED_HIGH，实际 ${findings[0].subtype}`)
    assert.ok(findings[0].sinkAttribute?.includes('High'))
    assert.ok(findings[0].sinkAttribute?.includes('TaintedInput'))
  })

  it('默认规则包集成: 通过 taint-flow-java-default pack 应正常加载并检出 XXE', async () => {
    const code = `package com.example;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class PackXxeDemo {
    public void parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(in);
    }
}
`
    const findings = await analyzeJavaXxe(
      { 'PackXxeDemo.java': code },
      { checkerIds: [], checkerPackIds: ['taint-flow-java-default'] }
    )
    assert.ok(findings.length >= 1, `taint-flow-java-default 应检出 XXE，实际 ${findings.length}`)
  })

  it('对抗回归 FN1: TransformerFactory 仅设 FEATURE_SECURE_PROCESSING + ACCESS_EXTERNAL_DTD="" 缺 ACCESS_EXTERNAL_STYLESHEET 必须检出', async () => {
    const code = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.transform.Source;
import javax.xml.transform.Result;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;

public class TransformPartialHardening {
    public void convert(Source src, Result res) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        Transformer transformer = tf.newTransformer();
        transformer.transform(src, res);
    }
}
`
    const findings = await analyzeJavaXxe({ 'TransformPartialHardening.java': code })
    assert.strictEqual(findings.length, 1, `缺少 ACCESS_EXTERNAL_STYLESHEET="" 的 TransformerFactory 必须检出，实际 ${findings.length}`)
    assert.strictEqual(findings[0].sinkRule, 'javax.xml.transform.Transformer.transform')
  })

  it('对抗回归 FN2: SchemaFactory 仅设 FEATURE_SECURE_PROCESSING + ACCESS_EXTERNAL_DTD="" 缺 ACCESS_EXTERNAL_SCHEMA 必须检出', async () => {
    const code = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.transform.Source;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;

public class SchemaPartialHardening {
    public void check(Source xml) throws Exception {
        SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        sf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        Schema schema = sf.newSchema();
        Validator validator = schema.newValidator();
        validator.validate(xml);
    }
}
`
    const findings = await analyzeJavaXxe({ 'SchemaPartialHardening.java': code })
    assert.strictEqual(findings.length, 1, `缺少 ACCESS_EXTERNAL_SCHEMA="" 的 SchemaFactory 必须检出，实际 ${findings.length}`)
    assert.strictEqual(findings[0].sinkRule, 'javax.xml.validation.Validator.validate')
  })

  it('对抗回归 FN3: XMLInputFactory 仅设 IS_SUPPORTING_EXTERNAL_ENTITIES=false 未禁 SUPPORT_DTD 必须检出', async () => {
    const vulnerableCode = `package com.example;
import javax.xml.stream.XMLInputFactory;
import java.io.StringReader;

public class StaxPartialHardening {
    public void readXml(String xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.createXMLStreamReader(new StringReader(xml));
    }
}
`
    const findings = await analyzeJavaXxe({ 'StaxPartialHardening.java': vulnerableCode })
    assert.strictEqual(findings.length, 1, `仅设 IS_SUPPORTING_EXTERNAL_ENTITIES=false 不足以防外部 DTD，必须检出，实际 ${findings.length}`)

    const safeComboCode = `package com.example;
import javax.xml.XMLConstants;
import javax.xml.stream.XMLInputFactory;
import java.io.StringReader;

public class StaxDtdPropHardened {
    public void readXml(String xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.createXMLStreamReader(new StringReader(xml));
    }
}
`
    const safeFindings = await analyzeJavaXxe({ 'StaxDtdPropHardened.java': safeComboCode })
    assert.strictEqual(safeFindings.length, 0, `IS_SUPPORTING_EXTERNAL_ENTITIES=false + ACCESS_EXTERNAL_DTD="" 应 0 误报，实际 ${safeFindings.length}`)
  })

  it('对抗回归 FP1: 非 javax.xml.* 自定义类 com.myapp.json.SchemaFactory 应 0 误报', async () => {
    const customSchemaFactory = `package com.myapp.json;

public class SchemaFactory {
    public static SchemaFactory newInstance(String uri) {
        return new SchemaFactory();
    }
    public JsonSchema newSchema() {
        return new JsonSchema();
    }
}
`
    const customSchema = `package com.myapp.json;

public class JsonSchema {
    public JsonValidator newValidator() {
        return new JsonValidator();
    }
}
`
    const customValidator = `package com.myapp.json;

public class JsonValidator {
    public void validate(String payload) {}
}
`
    const callerCode = `package com.example;
import com.myapp.json.SchemaFactory;
import com.myapp.json.JsonSchema;
import com.myapp.json.JsonValidator;

public class CustomJsonCheck {
    public void checkJson(String payload) {
        SchemaFactory sf = SchemaFactory.newInstance("https://json-schema.org/draft/2020-12/schema");
        JsonSchema schema = sf.newSchema();
        JsonValidator validator = schema.newValidator();
        validator.validate(payload);
    }
}
`
    const dummyXmlSibling = `package com.example;
import javax.xml.XMLConstants;

public class XmlConstHolder {
    public String ns() {
        return XMLConstants.W3C_XML_SCHEMA_NS_URI;
    }
}
`
    const findings = await analyzeJavaXxe({
      'com/myapp/json/SchemaFactory.java': customSchemaFactory,
      'com/myapp/json/JsonSchema.java': customSchema,
      'com/myapp/json/JsonValidator.java': customValidator,
      'com/example/CustomJsonCheck.java': callerCode,
      'com/example/XmlConstHolder.java': dummyXmlSibling,
    })
    assert.strictEqual(findings.length, 0, `非 javax.xml.* 的 com.myapp.json.SchemaFactory 必须 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('全局状态不变性与性能护栏: 扫描前后 BasicRuleHandler.getRules().length 不变，且无 javax.xml 项目不触发全量调用图', async () => {
    const prevRuleConfigFile = config.ruleConfigFile
    config.ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java.json')
    const rulesLenBefore = BasicRuleHandler.getRules().length
    config.ruleConfigFile = prevRuleConfigFile

    const xmlCode = `package com.example;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;

public class RulesInvariantDemo {
    public void parse(InputStream in) throws Exception {
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }
}
`
    const xmlFindings = await analyzeJavaXxe({ 'RulesInvariantDemo.java': xmlCode })
    assert.strictEqual(xmlFindings.length, 1)

    config.ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java.json')
    const rulesLenAfter = BasicRuleHandler.getRules().length
    config.ruleConfigFile = prevRuleConfigFile
    assert.strictEqual(
      rulesLenAfter,
      rulesLenBefore,
      `BasicRuleHandler.getRules().length 扫描前后必须保持不变 (${rulesLenBefore} vs ${rulesLenAfter})`
    )

    const plainCode = `package com.example;

public class PlainJavaApp {
    public int add(int a, int b) {
        return a + b;
    }
}
`
    const origGetAllCgEps = FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph
    let cgEpCollectCalls = 0
    FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph = (...args: any[]) => {
      cgEpCollectCalls += 1
      return origGetAllCgEps.apply(FullCallGraphFileEntryPoint, args)
    }
    try {
      const plainFindings = await analyzeJavaXxe({ 'PlainJavaApp.java': plainCode })
      assert.strictEqual(plainFindings.length, 0)
      assert.strictEqual(
        cgEpCollectCalls,
        0,
        `无 javax.xml.* 引用的普通 Java 项目应直接跳过 prepareEntryPoints，实际采集调用图入口 ${cgEpCollectCalls} 次`
      )
    } finally {
      FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph = origGetAllCgEps
    }
  })
})
