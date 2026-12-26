// SPDX-License-Identifier: MIT
import 'bare-wdk-runtime/global'
import 'bare-structured-clone/global'

export * from './src/index.mjs' with { imports: 'bare-wdk-runtime/imports' }
export { default } from './src/index.mjs' with { imports: 'bare-wdk-runtime/imports' }
