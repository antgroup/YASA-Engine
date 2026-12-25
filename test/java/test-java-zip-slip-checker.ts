import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const ROOT = path.resolve(__dirname, '../..')
const CHECKER = 'taint_flow_java_zip_slip'
const RULES = path.join(ROOT, 'resource/example-rule-config/rule_config_java_zip_slip.json')

interface Scenario { id: string; description: string; methods: string; vulnerable: boolean }
interface Result {
  sinkInfo?: { sinkAttribute?: string[] }
  locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } } }>
  codeFlows?: Array<{ threadFlows?: Array<{ locations?: Array<{ location?: { physicalLocation?: { region?: { snippet?: { text?: string } } } } }> }> }>
}

const method = (body: string, params = 'ZipEntry entry, File dest'): string =>
  `public void extract(${params}) throws Exception {\n${body}\n}`
const scenarios: Scenario[] = [
  { id: 'ZipStream', description: 'ZipInputStream iteration into FileOutputStream', vulnerable: true,
    methods: method('ZipEntry entry;\nwhile ((entry = zip.getNextEntry()) != null) {\nnew FileOutputStream(new File(dest, entry.getName()));\n}', 'ZipInputStream zip, File dest') },
  { id: 'ZipEnumeration', description: 'ZipFile.entries enumeration', vulnerable: true,
    methods: method('java.util.Enumeration<? extends ZipEntry> entries = zip.entries();\nwhile (entries.hasMoreElements()) {\nZipEntry entry = entries.nextElement();\nnew FileOutputStream(new File(dest, entry.getName()));\n}', 'ZipFile zip, File dest') },
  { id: 'JarEnumeration', description: 'JarFile and JarEntry', vulnerable: true,
    methods: method('java.util.Enumeration<JarEntry> entries = jar.entries();\nwhile (entries.hasMoreElements()) {\nJarEntry entry = entries.nextElement();\nnew FileOutputStream(new File(dest, entry.getName()));\n}', 'JarFile jar, File dest') },
  { id: 'TarStream', description: 'TarArchiveInputStream iteration', vulnerable: true,
    methods: method('TarArchiveEntry entry;\nwhile ((entry = tar.getNextTarEntry()) != null) {\nFiles.copy(tar, dest.resolve(entry.getName()));\n}', 'TarArchiveInputStream tar, Path dest') },
  { id: 'ArchiveInterface', description: 'ArchiveEntry interface getter', vulnerable: true,
    methods: method('Files.write(dest.resolve(entry.getName()), new byte[0]);', 'ArchiveEntry entry, Path dest') },
  { id: 'SevenZip', description: 'SevenZArchiveEntry getter', vulnerable: true,
    methods: method('new FileOutputStream(new File(dest, entry.getName()));', 'SevenZArchiveEntry entry, File dest') },
  { id: 'PathsOutput', description: 'Paths.get into Files.newOutputStream', vulnerable: true,
    methods: method('Path out = Paths.get(dest.toString(), entry.getName());\nFiles.newOutputStream(out);', 'ZipEntry entry, Path dest') },
  { id: 'ResolveCopy', description: 'Path.resolve into Files.copy', vulnerable: true,
    methods: method('Path out = dest.resolve(entry.getName());\nFiles.copy(input, out);', 'ZipEntry entry, Path dest, InputStream input') },
  { id: 'FilesWrite', description: 'Files.write destination argument', vulnerable: true,
    methods: method('Files.write(dest.resolve(entry.getName()), new byte[0]);', 'ZipEntry entry, Path dest') },
  { id: 'CommonsCopy', description: 'FileUtils.copyInputStreamToFile destination argument', vulnerable: true,
    methods: method('FileUtils.copyInputStreamToFile(input, new File(dest, entry.getName()));', 'ZipEntry entry, File dest, InputStream input') },
  { id: 'HelperArgument', description: 'taint propagation into a private helper', vulnerable: true,
    methods: method('write(entry.getName(), dest);') + '\nprivate void write(String name, File dest) throws Exception {\nnew FileOutputStream(new File(dest, name));\n}' },
  { id: 'HelperReturn', description: 'taint propagation from a helper return value', vulnerable: true,
    methods: method('new FileOutputStream(new File(dest, entryName(entry)));') + '\nprivate String entryName(ZipEntry entry) {\nreturn entry.getName();\n}' },
  { id: 'InlineEntry', description: 'getNextEntry().getName without a local entry declaration', vulnerable: true,
    methods: method('new FileOutputStream(new File(dest, zip.getNextEntry().getName()));', 'ZipInputStream zip, File dest') },
  { id: 'Qualified', description: 'fully qualified Java API names', vulnerable: true,
    methods: method('new java.io.FileOutputStream(new java.io.File(dest, entry.getName()));', 'java.util.zip.ZipEntry entry, java.io.File dest') },
  { id: 'PackageUtility', description: 'package-visible utility without main or controller', vulnerable: true,
    methods: 'void unpack(ZipEntry entry, File dest) throws Exception {\nnew FileOutputStream(new File(dest, entry.getName()));\n}' },
  { id: 'LateCheck', description: 'a check after the write does not suppress it', vulnerable: true,
    methods: method('File out = new File(dest, entry.getName());\nnew FileOutputStream(out);\nif (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) throw new IOException();') },
  { id: 'UnrelatedCheck', description: 'a different checked path does not protect the destination', vulnerable: true,
    methods: method('File other = new File(dest, "fixed");\nif (!other.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) throw new IOException();\nnew FileOutputStream(new File(dest, entry.getName()));') },
  { id: 'LoggingCheck', description: 'logging a rejected path is not a terminating guard', vulnerable: true,
    methods: method('String name = entry.getName();\nif (name.contains("..")) System.out.println("rejected");\nnew FileOutputStream(new File(dest, name));') },
  { id: 'GuardBypassBranch', description: 'an OR branch does not establish confinement', vulnerable: true,
    methods: method('Path out = dest.resolve(entry.getName()).normalize();\nif (out.startsWith(dest) || allow) Files.write(out, new byte[0]);', 'ZipEntry entry, Path dest, boolean allow') },
  { id: 'ReassignedName', description: 'a replacement name invalidates a previous rejection guard', vulnerable: true,
    methods: method('String name = entry.getName();\nif (name.contains("..")) return;\nname = second.getName();\nnew FileOutputStream(new File(dest, name));', 'ZipEntry entry, ZipEntry second, File dest') },
  { id: 'ReassignedPath', description: 'a replacement path invalidates previous confinement', vulnerable: true,
    methods: method('Path out = dest.resolve(entry.getName()).normalize();\nif (!out.startsWith(dest)) return;\nout = dest.resolve(second.getName());\nFiles.write(out, new byte[0]);', 'ZipEntry entry, ZipEntry second, Path dest') },
  { id: 'StringPrefix', description: 'String.startsWith without a separator is not path confinement', vulnerable: true,
    methods: method('File out = new File(dest, entry.getName());\nif (!out.getCanonicalPath().startsWith(dest.getCanonicalPath())) return;\nnew FileOutputStream(out);') },
  { id: 'ConditionalExit', description: 'an optional throw does not dominate the write', vulnerable: true,
    methods: method('String name = entry.getName();\nif (name.contains("..")) { if (stop) throw new IOException(); }\nnew FileOutputStream(new File(dest, name));', 'ZipEntry entry, File dest, boolean stop') },
  { id: 'CaughtRejection', description: 'a caught rejection does not protect the subsequent write', vulnerable: true,
    methods: method('String name = entry.getName();\ntry { if (name.contains("..")) throw new IOException(); } catch (IOException ex) { System.out.println(ex); }\nnew FileOutputStream(new File(dest, name));') },
  { id: 'UnusedBasename', description: 'extracting a basename does not sanitize the raw alias', vulnerable: true,
    methods: method('String raw = entry.getName();\nString clean = FilenameUtils.getName(raw);\nnew FileOutputStream(new File(dest, raw));') },
  { id: 'NormalizeOnly', description: 'normalization without a confinement check remains reportable', vulnerable: true,
    methods: method('Files.write(dest.resolve(entry.getName()).normalize(), new byte[0]);', 'ZipEntry entry, Path dest') },
  { id: 'CanonicalGuard', description: 'canonical confinement with a directory separator', vulnerable: false,
    methods: method('File out = new File(dest, entry.getName());\nif (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) throw new IOException();\nnew FileOutputStream(out);') },
  { id: 'RealPathGuard', description: 'toRealPath confinement', vulnerable: false,
    methods: method('Path out = dest.resolve(entry.getName()).toRealPath();\nif (!out.startsWith(dest.toRealPath())) return;\nFiles.write(out, new byte[0]);', 'ZipEntry entry, Path dest') },
  { id: 'NormalizedGuard', description: 'normalized Path confinement', vulnerable: false,
    methods: method('Path base = dest.normalize();\nPath out = base.resolve(entry.getName()).normalize();\nif (!out.startsWith(base)) throw new IOException();\nFiles.write(out, new byte[0]);', 'ZipEntry entry, Path dest') },
  { id: 'ConditionalConfinement', description: 'a write inside the successful confinement branch', vulnerable: false,
    methods: method('Path out = dest.resolve(entry.getName()).normalize();\nif (out.startsWith(dest)) Files.write(out, new byte[0]);', 'ZipEntry entry, Path dest') },
  { id: 'FilenameBasename', description: 'FilenameUtils.getName sanitizes its returned value', vulnerable: false,
    methods: method('String name = FilenameUtils.getName(entry.getName());\nnew FileOutputStream(new File(dest, name));') },
  { id: 'PathBasename', description: 'Paths.get(name).getFileName strips directory components', vulnerable: false,
    methods: method('Path leaf = Paths.get(entry.getName()).getFileName();\nFiles.write(dest.resolve(leaf), new byte[0]);', 'ZipEntry entry, Path dest') },
  { id: 'RejectReturn', description: 'parent traversal rejection by early return', vulnerable: false,
    methods: method('String name = entry.getName();\nif (name.contains("..")) return;\nnew FileOutputStream(new File(dest, name));') },
  { id: 'RejectThrow', description: 'parent traversal rejection by throw', vulnerable: false,
    methods: method('String name = entry.getName();\nif (name.contains("..")) throw new IOException();\nnew FileOutputStream(new File(dest, name));') },
  { id: 'RejectContinue', description: 'per-entry rejection by continue', vulnerable: false,
    methods: method('ZipEntry entry;\nwhile ((entry = zip.getNextEntry()) != null) {\nString name = entry.getName();\nif (name.contains("..")) continue;\nnew FileOutputStream(new File(dest, name));\n}', 'ZipInputStream zip, File dest') },
  { id: 'GuardedHelper', description: 'a confined immutable Path passed to a write helper', vulnerable: false,
    methods: method('Path out = dest.resolve(entry.getName()).normalize();\nif (!out.startsWith(dest)) return;\nwrite(out);', 'ZipEntry entry, Path dest') + '\nprivate void write(Path out) throws Exception {\nFiles.write(out, new byte[0]);\n}' },
  { id: 'BasenameHelper', description: 'basename sanitization survives a helper call', vulnerable: false,
    methods: method('write(FilenameUtils.getName(entry.getName()), dest);') + '\nprivate void write(String name, File dest) throws Exception {\nnew FileOutputStream(new File(dest, name));\n}' },
  { id: 'PathOnly', description: 'constructing a path without a write is not a sink', vulnerable: false,
    methods: method('File out = new File(dest, entry.getName());\nSystem.out.println(out);') },
  { id: 'UnrelatedGetter', description: 'File.getName is not an archive source', vulnerable: false,
    methods: method('new FileOutputStream(new File(dest, file.getName()));', 'File file, File dest') },
  { id: 'ConstantDestination', description: 'an unused archive name does not taint a constant destination', vulnerable: false,
    methods: method('String unused = entry.getName();\nnew FileOutputStream(new File(dest, "fixed.txt"));') },
  { id: 'IncomingUtility', description: 'an extraction utility with incoming callgraph edges', vulnerable: true,
    methods: method('unpack(entry, dest);') + '\npublic void unpack(ZipEntry entry, File dest) throws Exception {\nnew FileOutputStream(new File(dest, entry.getName()));\n}' },
  { id: 'MixedHelperCalls', description: 'a safe helper invocation does not sanitize a later raw invocation', vulnerable: true,
    methods: method('String raw = entry.getName();\nwrite(FilenameUtils.getName(raw), dest);\nwrite(raw, dest);') + '\nprivate void write(String name, File dest) throws Exception {\nnew FileOutputStream(new File(dest, name));\n}' },
  { id: 'CanonicalPrefixVariable', description: 'a canonical directory prefix stored in a local variable', vulnerable: false,
    methods: method('File out = new File(dest, entry.getName());\nString prefix = dest.getCanonicalPath() + File.separator;\nif (!out.getCanonicalPath().startsWith(prefix)) return;\nnew FileOutputStream(out);') },
  { id: 'ShadowedArchiveClass', description: 'a local ZipEntry class takes precedence over a wildcard import', vulnerable: false,
    methods: 'static class ZipEntry { public String getName() { return "fixed.txt"; } }\n' + method('new FileOutputStream(new File(dest, entry.getName()));') },
]

function source(scenario: Scenario): string {
  return `package zipfixtures;
import java.io.*;
import java.nio.file.*;
import java.util.zip.*;
import java.util.jar.*;
import org.apache.commons.compress.archivers.ArchiveEntry;
import org.apache.commons.compress.archivers.tar.*;
import org.apache.commons.compress.archivers.sevenz.*;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;
public class ${scenario.id} {\n${scenario.methods}\n}\n`
}

function scan(root: string, name: string, cases: Scenario[], extra: string[]): Result[] {
  const input = path.join(root, name, 'source')
  const report = path.join(root, name, 'output')
  fs.mkdirSync(input, { recursive: true })
  for (const scenario of cases) fs.writeFileSync(path.join(input, `${scenario.id}.java`), source(scenario))
  const args = ['--require', require.resolve('tsx/cjs'), path.join(ROOT, 'src/main.ts'), '--sourcePath', input,
    '--language', 'java', '--report', report, '--workerCount', '0', ...extra]
  let log: string
  try {
    log = execFileSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8', timeout: 180000, maxBuffer: 16 * 1024 * 1024 })
  } catch (error: any) {
    throw new Error(`CLI scan ${name} failed:\n${error.stdout ?? ''}\n${error.stderr ?? ''}`)
  }
  fs.writeFileSync(path.join(root, name, 'scan.log'), log)
  assert.ok(!/Error occur(?:r)?ed|parse failed/i.test(log), log)
  const sarifPath = path.join(report, 'report.sarif')
  if (!fs.existsSync(sarifPath)) return []
  return JSON.parse(fs.readFileSync(sarifPath, 'utf8')).runs.flatMap((run: { results?: Result[] }) => run.results ?? [])
}

function forCase(results: Result[], scenario: Scenario): Result[] {
  return results.filter((result) => (result.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/').endsWith(`/${scenario.id}.java`))
}

function assertTrace(result: Result): void {
  const steps = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(steps.length >= 2, 'Expected a real taint code flow')
  const snippets = steps.map((step) => step.location?.physicalLocation?.region?.snippet?.text ?? '')
  assert.ok(snippets[0].includes('SOURCE:') && snippets[0].includes('getName'), snippets.join('\n'))
  assert.ok(snippets[snippets.length - 1].includes('SINK:'), snippets.join('\n'))
  assert.ok(result.sinkInfo?.sinkAttribute?.includes('CWE-22'))
}

describe('Java archive extraction path traversal checker', function () {
  this.timeout(240000)
  let root: string
  let results: Result[]
  before(() => {
    root = process.env.YASA_ZIP_SLIP_TEST_OUTPUT || fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-zip-slip-'))
    fs.mkdirSync(root, { recursive: true })
    results = scan(root, 'configured', scenarios, ['--checkerPackIds', 'taint-flow-java-zip-slip', '--ruleConfigFile', RULES])
  })
  after(() => { if (root && !process.env.YASA_ZIP_SLIP_TEST_OUTPUT) fs.rmSync(root, { recursive: true, force: true }) })

  for (const scenario of scenarios) {
    it(`${scenario.vulnerable ? 'detects' : 'accepts'} ${scenario.description}`, () => {
      const findings = forCase(results, scenario)
      if (scenario.vulnerable) {
        assert.ok(findings.length > 0, `Missing finding: ${scenario.id}`)
        findings.forEach(assertTrace)
      } else assert.strictEqual(findings.length, 0, `Unexpected finding: ${scenario.id}`)
    })
  }

  it('uses built-in rules with --checkerIds and no external config or pack', () => {
    const cases = scenarios.filter((s) => ['ZipStream', 'NormalizedGuard', 'FilenameBasename'].includes(s.id))
    const builtins = scan(root, 'builtins', cases, ['--checkerIds', CHECKER])
    for (const scenario of cases) assert.strictEqual(forCase(builtins, scenario).length > 0, scenario.vulnerable, scenario.id)
    builtins.forEach(assertTrace)
  })

  it('honors ONLY_CUSTOM entrypoints while still introducing archive getter sources', () => {
    const scenario = scenarios.find((s) => s.id === 'HelperArgument')!
    const config = JSON.parse(fs.readFileSync(RULES, 'utf8'))
    config[0].entrypoints = [{ packageName: 'zipfixtures.HelperArgument', functionName: 'extract', filePath: '/HelperArgument.java' }]
    const configPath = path.join(root, 'custom-rules.json')
    fs.writeFileSync(configPath, JSON.stringify(config))
    const custom = scan(root, 'custom', [scenario], ['--checkerIds', CHECKER, '--entrypointMode', 'ONLY_CUSTOM', '--ruleConfigFile', configPath])
    assert.ok(forCase(custom, scenario).length > 0)
    custom.forEach(assertTrace)
  })
})
