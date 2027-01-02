/**
 * 从函数 AST 参数列表中提取指定索引范围的 PYTHON_INPUT 污点源描述
 * @param fileName 函数所在文件路径
 * @param funcName 函数名
 * @param funcAst 函数定义 AST 节点
 * @param paramIndexArray 需要标记的参数索引数组，为 null 或 undefined 时匹配全部合法参数
 * @returns {any[]} 生成的污点源对象数组
 */
function findSourceOfFuncParam(fileName: any, funcName: any, funcAst: any, paramIndexArray?: number[]) {
  const sourceArray: any[] = []

  if (!funcAst || !Array.isArray(funcAst.parameters)) {
    return sourceArray
  }

  for (const index in funcAst.parameters) {
    const param = funcAst.parameters[index]
    if (
      !param ||
      param.type !== 'VariableDeclaration' ||
      param.id?.type !== 'Identifier' ||
      typeof param.id.name !== 'string' ||
      param.id.name.trim().length === 0
    ) {
      continue
    }

    const indexMatch = !paramIndexArray || paramIndexArray.includes(Number(index))
    if (!indexMatch) {
      continue
    }

    const source = {
      introPoint: 4,
      kind: 'PYTHON_INPUT',
      path: param.id.name,
      scopeFunc: funcName,
      scopeFile: fileName,
      locStart: funcAst.loc?.start?.line,
      locEnd: funcAst.loc?.end?.line,
      locColumnStart: funcAst.loc?.start?.column,
      locColumnEnd: funcAst.loc?.end?.column,
    }
    sourceArray.push(source)
  }

  return sourceArray
}

export = {
  findSourceOfFuncParam,
}
