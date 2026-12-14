# wasmseal

> **WebAssembly 供应链安全** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
手写 WASM 二进制解析器提取 import/export 能力面，量化模块能触达多少外部函数/内存并标记过宽 WASI 权限。

## 市场痛点
WASM 模块常被当成「沙箱就安全」，但一个 fd_write + proc_exit + 内存导出就够了；没人清点能力面。

## 三步跑通

```bash
cd wasmseal
python -m wasmseal demo --dir demo-out --format text
```

真实输出要点：手写构建 demo.wasm：11 个 import（10 WASI + env.system）、导出 memory → WS001/WS002/WS003 全中

不传 `--format` 默认 text；传 `--format json` 得到结构化结果，两种格式**共用同一 Report**，结论一致。
`--fail-on` 可设门禁（默认 none，不拦截）；有发现时按严重级返回 exit 1。

## 配置文件
`config/example.yaml` 给出关键可调参数（本工具本体零依赖，配置示例用于说明可调维度与集成方式）。

## 验证标准

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- 全部测试通过（本仓 8 项）
- text 与 json 的 finding 数与规则号一致
- demo 在干净目录可复现，输出含真实证据行
- 空输入必须产出可见 note（「无发现 ≠ 安全」）

## 设计身份

1. **证据可复核**：每条结论带行号 + 原始证据行，能自己验证而非被信任。
2. **静默即失败**：无命中时显式说明检测边界，不让用户误以为通过即安全。
3. **异常兜底宽**：解析失败给明确错误，不吞掉、不裸栈。

## 可扩展方向
解析 component model；对接 wasmtime 运行时策略；生成能力锁文件（capability lock）

## 许可
MIT · xuange-hu
