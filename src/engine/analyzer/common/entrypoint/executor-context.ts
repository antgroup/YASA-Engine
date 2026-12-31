import { AsyncLocalStorage } from 'node:async_hooks'
import type { DataflowWriterContext } from '../dataflow-writer-context'
import type { LocalResultBuffer } from '../local-result-buffer'

interface ExecutorContext {
  writerContext: DataflowWriterContext
  resultBuffer: LocalResultBuffer
}

// 读写双方共享同一个 ALS。这里只依赖类型，写入路径无需加载执行器。
const storage = new AsyncLocalStorage<ExecutorContext>()

export function runWithExecutorContext<T>(context: ExecutorContext, callback: () => T): T {
  return storage.run(context, callback)
}

export function getCurrentExecutorResultBuffer(): LocalResultBuffer | undefined {
  return storage.getStore()?.resultBuffer
}

export function getCurrentExecutorWriterContext(): DataflowWriterContext | undefined {
  return storage.getStore()?.writerContext
}
