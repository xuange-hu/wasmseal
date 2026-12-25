# wasmseal


[![ci](https://github.com/xuange-hu/wasmseal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/wasmseal/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/wasmseal/releases/tag/v1)

> **WebAssembly 供应链安全** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
手写 WASM 二进制解析器提取 import/export 能力面，量化模块能触达多少外部函数/内存并标记过宽 WASI 权限。

## 市场痛点
WASM 模块常被当成「沙箱就安全」，但一个 fd_write + proc_exit + 内存导出就够了；没人清点能力面。

## 三步跑通

```bash
cd wasmseal
python -m pip install "wasmseal @ git+https://github.com/xuange-hu/wasmseal@v1"
python -m wasmseal demo --dir demo-out --format text
```

第一条命令输出：

```text
wasmseal report
  sections    : 2
  imports     : 11  {'import_func': 11, 'export_mem': 1, 'export_func': 1}
  exports     : 2
  findings    : 4
  [import] wasi_snapshot_preview1.fd_write (func)
  [import] wasi_snapshot_preview1.fd_read (func)
  [import] wasi_snapshot_preview1.proc_exit (func)
  [import] wasi_snapshot_preview1.environ_get (func)
  [import] wasi_snapshot_preview1.args_get (func)
  [import] wasi_snapshot_preview1.clock_time_get (func)
  [import] wasi_snapshot_preview1.random_get (func)
  [import] wasi_snapshot_preview1.path_open (func)
  [import] wasi_snapshot_preview1.fd_close (func)
  [import] wasi_snapshot_preview1.fd_seek (func)
  [import] env.system (func)
  [export] memory (mem)
  [export] run (func)
  [high    ] WS001 broad WASI surface: 10 imports
  [high    ] WS002 memory exported (writable state reachable by host)
  [critical] WS003 host process execution import
  [medium  ] WS004 WASI I/O or process-exit capability
  note: capabilities are declared surface; runtime behavior is not analyzed
```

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
