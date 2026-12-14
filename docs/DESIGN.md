# wasmseal · 设计说明

## 定位
手写 WASM 二进制解析器提取 import/export 能力面，量化模块能触达多少外部函数/内存并标记过宽 WASI 权限。

## 核心机制
手写构建 demo.wasm：11 个 import（10 WASI + env.system）、导出 memory → WS001/WS002/WS003 全中

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
解析 component model；对接 wasmtime 运行时策略；生成能力锁文件（capability lock）
