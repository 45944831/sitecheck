# 更新日志

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## 2.0.6 — 2026-12-22

在 v2.0.5 基础上完成两轮工作：① 对代码、测试、CI 与产物的 12 项优化空间逐条落地；② 迁移本地 `weaknet` / `perfara` 项目的测试方法做了一轮深度测试，新增 265 项测试并修复 7 个隐藏缺陷。判定树与退出码语义不变。

### P0 正确性与安全
- **中文 / IDN 域名**：新增 `domain.to_ascii()`，在 DNS 查询、TLS SNI、证书 SAN 匹配、hosts 读写、备用域名与远程情报源全线统一到 IDNA ASCII；`例子.测试` 不再被误判成证书不匹配 / DNS 污染。
- **取消贯穿全阶段**：`_resolve_all()`、`_check_control()`、`_check_ipv6_outbound()`、备用域名探测与 `analyze()` 全部改为受控并发提交 + 阶段结束检查取消信号；取消后不再拉取远程情报或发起后续阶段。
- **hosts 写入证书门禁**：CLI 与 GUI 的 `--apply-hosts` /「写入 hosts」一律只写 `report.real_ips`（通过证书校验的 IP），`--ip` 与手填 IP 不能绕过校验；未验证项会明确提示并忽略。

### P1 稳定性、资源与测试盲区
- **GUI 零测试已补齐**：新增 `tests/test_gui.py`，offscreen 覆盖窗口构造、进度、结果导出、CSV、取消、提权与 Worker；`sitecheck_gui` 从 0% → 100%（631 语句）。
- **资源回收**：`http_probe()` 在 `wrap_socket` 失败时显式关闭裸 socket，避免 `--watch` 长期运行累积 fd。
- **hosts 写入健壮性**：`restore()` 与 `apply()` 共用唯一临时文件 + `os.replace` 原子替换并保留原权限；备份前预检写权限/占用，无权限时不再生成无用备份或裁剪旧备份。
- **导出安全**：统一 `render.html_shell()` 对标题转义；批量 CSV 改用 `csv.writer`，正确处理逗号 / 引号 / 换行。
- **耗时优化**：`familycheck.check_domain()` 并发探测候选 IP 并加单域名预算；`dnsbench._bench_server()` 单台 14 次查询并发；`audit.run()` 按 `as_completed` 收割且保持行号对齐；GUI 进度条单调不减。

### P2 工程化与可维护性
- **构建产物**：`build.py` 每次打包只保留最近 2 份 `prev-*`，新增 `python build.py clean`。
- **质量门禁**：CI 与 Release 增加 `ruff check .`、`mypy src`（dev 依赖加 mypy）及 `--cov=sitecheck --cov=sitecheck_gui --cov-fail-under=100`；CI 安装 PyQt5 与 Linux Qt 运行库。
- **重复与过期内容**：`verdict._judge_impl()` 不再写 `report.tips`（改由 `judge()` 统一计算）；HTML 外壳与 Layer 中文标签全项目共用一份；DoH / 远程源 / CONNECT 的 User-Agent 统一取 `__version__`；v1.0 审查文档与旧 DNS 实测报告已标注历史存档。
- **可配置清单**：新增 `SITECHECK_CONFIG` JSON 覆盖控制组、UDP / DoH 端点、远程 hosts 源、服务域名族与画像清单。
- **验证**：520 项测试全过，`sitecheck` + `sitecheck_gui` 共 4468 语句 100% 覆盖，`ruff check .` 与 `mypy src` 全过。

### 深度测试（迁移 weaknet / perfara 方法）
新增 `test_property_invariants.py` / `test_deep_fuzz.py` / `test_fault_injection.py` / `test_quality_budget.py`，
落地属性不变量、固定种子结构化 fuzz、故障注入、质量预算棘轮、防死测试、测试隔离守卫与产物差分冒烟 7 套方法。
**发现并修复 7 个原有测试（含 100% 覆盖率）漏掉的缺陷**：
- `to_ascii()` 遇 IDNA 拒绝标签时原样透出非 ASCII → 逐标签剥离，保证输出纯 ASCII 且幂等；
- `build_query()` 遇非法域名抛 `UnicodeError` → 统一走逐标签回退，报文永不崩；
- DoH 返回非 DNS 垃圾被当成 `NOERROR` → 校验 QR 位，非法报文降级 `rcode=-1`；
- DNS TCP 半截长度前缀被误解析 → 长度不足/越界均降级；
- `normalize_domain('[')` 幂等性破坏 → IPv6 分支要求同时有 `]`，端口分支要求纯数字；
- `to_ascii()` 未剥离前导点 → `rstrip(".")` 改为 `strip(".")`；
- `normalize_domain()` 遇 IDNA 剥离后新产生的端口/IPv6 形式（如 `":\x800"`、`"[:0]"`）幂等性破坏
  → 改为迭代到固定点（单遍处理无法覆盖剥离后暴露的新形式）。此例由 CI 上 Hypothesis 的不同随机种子发现。
- 静默异常预算按文件锁定（16 处上限，只许减不许增），测试代码静态禁止写真实 hosts。

- **最终验证**：785 项测试全过，双包 4477 语句 100% 覆盖，`ruff` / `mypy` 全绿；真实网络与打包产物冒烟通过。详见 `docs/深度测试报告.md`。

## 2.0.5 — 2026-12-09

全量补齐此前分析出的检测手段与测试套件缺口。判定树、退出码语义与本机的 hosts 行为均不变；新增的诊断数据全部是旁证，不参与判定。

### 取消不及时的并发缺陷修复（CI 发现）

- **症状**：v2.0.5 首次发布时，CI 的 ubuntu/py3.13 矩阵失败 —— `test_probe_candidates_cancel_stops_promptly` 断言「取消后不应把候选全探完」，但实际 20 个候选全被探测了。
- **根因（生产代码缺陷，非测试脆弱）**：`_probe_candidates()` 两个阶段都是「一次性把候选全部 `submit` 到线程池，再收割结果」。取消信号只在收割第一个结果时才被检查，而线程池早已把剩余候选全跑起来了 —— 用户点了取消，探测仍在继续，违背了「取消要尽快停下来」的预期。
- **修复**：改成「边收割边补充」—— 每轮只保持不超过 `MAX_WORKERS` 个任务在飞，每次收割前先检查取消信号，命中即停止提交新任务。阶段 A（TCP）与阶段 B（TLS/HTTP）同步修复。
- **验证**：取消后调用数从「等于候选总数」降到「一个并发窗口 + 已启动的那批」（实测上限 14，候选 20 个），400 轮重复采样零失败。
- **测试同步加固**：原断言 `len(calls) < len(candidates)` 依赖时序，现补上确定的上界；另新增 `test_probe_candidates_cancel_during_phase_b` 覆盖阶段 B 的取消路径。
- 覆盖率仍为 **100%**（3615 语句全覆盖），`ruff check .` 全过，测试 470 → **471 项**。

### 覆盖率提升（91.62%）

- **测试 287 → 414 项**：新增 `test_coverage_cli.py` / `test_coverage_orchestrator.py` / `test_coverage_dns.py` / `test_coverage_proxy.py` / `test_coverage_audit.py`，用打桩覆盖命令行动作、调度阶段、DNS 传输、注册表/环境变量代理、CONNECT 隧道与 hosts 体检的分支。
- **总覆盖率 73% → 91.62%**（3605 语句中 3303 覆盖）。`cli.py` 44%→98%、`orchestrator.py` 61%→97%、`dns.py` 55%→98%、`proxy.py` 36%→100%、`audit.py` 48%→100%。
- 开发依赖增加 `pytest-cov`，README 补充覆盖率命令；全部测试仍不发外网、不改真实 hosts。

### 覆盖率再提升（98.64%）

- **测试 414 → 447 项**：新增 `test_coverage_deep_hosts.py` / `test_coverage_deep_probe.py` / `test_coverage_deep_render.py` / `test_coverage_deep_misc.py`，用假 socket、假证书、打桩解析器和内存数据覆盖 hosts 权限与占用判定、TLS 证书降级与异常归类、HTTP 边界、报告渲染组合、DNS 基准、诊断旁证、域名族判定、判定树分支与监控状态机。
- **总覆盖率 91.62% → 98.64%**（3605 语句中覆盖 3556，未覆盖 49）。`dnsbench.py` 75%→100%、`familycheck.py` 89%→100%、`verdict.py` 92%→99%、`diagnostics.py` 82%→99%、`hosts.py` 75%→98%、`probe.py` 76%→99%、`render.py` 89%→99%。
- 全部使用打桩与本地内存数据，不打真实网络、不改真实 hosts；没有用 `pragma: no cover` 或排除代码凑数字。`ruff check .` 全过。

### 测试桩抽查与修复（98.67%）

- 用临时 pytest 守卫拦截非本机 socket 连接、`urllib` 外网请求、真实 `subprocess` 与真实 hosts 文件写入，对 447 项测试全量复核，确认没有"靠网络失败碰巧通过"的假打桩。
- 修复 5 处未打实的桩：`test_coverage_dns.py` 与 `test_remote_ips.py` 的空 URL 用例实际回退到默认远端源并发真实 HTTP；`test_orchestrator.py::_offline` 与 `tests/test_e2e_local.py` 漏桩 `fetch_remote_ips`。现在空 URL 分支通过置空默认源触发，并用禁止访问的 `urlopen` 断言不出网。
- 总覆盖率 98.64% → **98.67%**（3605 语句中覆盖 3557，未覆盖 48）；测试数量仍 447，`ruff check .` 全过。

### 覆盖率 100%（剩余 48 行补齐）

- **测试 447 → 470 项**：新增 `test_coverage_100.py`，覆盖包版本兜底、CLI 入口与进度输出、备用域名 future 异常、同域绝对 URL 重定向、DNS 报文截断与空主机名、备份裁剪保留项、模型属性与代理地址边界、控制组/探测 future 异常、IPv6 对照解析异常、备用域名抖动过滤、HTML 紧凑文案截断、IPv6 证据文案与监控时间线输出。
- **修掉 3 处不可达 / 错误实现**：`dns.build_query()` 删除 IDNA 不可能产生的空标签分支；`hosts.detect_encoding()` 把 latin-1 从循环移到最终兜底（原循环永远先返回，兜底不可达）；`render._resolution_consistency()` 修正「本机 UDP 一家都没返回、只有 DoH 有结果」被误写成「本机 0 家 DNS 结果完全一致」的文案。
- **总覆盖率 98.67% → 100%**（3603 语句全覆盖）。再次用网络守卫全量复核，470 项全部通过且无非本机连接、真实 HTTP、真实 `subprocess` 或真实 hosts 写入；`ruff check .` 全过，未使用 `pragma: no cover` 或排除代码。

### 第二轮复盘补齐（修复后再审视）

- **HTTP 重定向跟随**：此前 `HttpResult.location` 只记不用，站点 301 跳到别处时结论可能针对错误落点。现在成功路径上有 3xx + Location 时，在**同一 IP** 上按 Location 有限跳跟随（最多 3 跳，短超时），记录每步跳转与最终落点（`Report.redirect`）。跳到外部域名立即停止并记录，绝不探测第三方；环检测 + 跳数上限防失控。纯诊断旁证，不参与判定。
- **DNS TTL 采集与呈现**：`dns.parse_response()` 此前解出 TTL 却丢弃。现在 A/AAAA 记录的 TTL 存入 `DnsResult.ttls`（同样用可选出参保持既有签名），报告 DNS 表带出；TTL ≤60s 提示「可能近期切换」，用于判断解析是否刚变更。
- **TLS 版本 / ALPN 呈现**：`TlsResult.version/alpn` 早已采集但报告从未显示。现在逐 IP 表格的 TLS 列附带 `TLSv1.3 / h2` 等（仅握手成功时），把已在手的信息用起来。
- **测试空白补齐**：`audit.py` 11%→48%、`dnsbench.py` 14%→75%、`proxy.py` 12%→36%（全项目 69%→73%）；新增 24 项确定性地测试，覆盖重定向跟随（同域链/外部域名/环/跳数上限）、TTL 采集、TLS 呈现，以及三个低覆盖模块的核心路径。
- **CI 风险修复**：E2E 自签证书目录 `tests/fixtures/` 此前未被 git 跟踪，一旦 commit 漏带，CI 6 组矩阵的 E2E 测试会全部失败。现已纳入跟踪。
- `schema_version` 6 → **7**（新增 `redirect` / `ttls` 字段）。

### 检测归因细分（零额外请求）

- **TCP 失败态归因**：`RST` / `TIMEOUT` / `REFUSED` / `UNREACHABLE` 四类给出不同处置建议 —— RST 是主动阻断（改 DNS 无效，需代理）、TIMEOUT 多为路由黑洞（换网络/出口可能改善）、REFUSED 是端口未开放、UNREACHABLE 是本机网络层问题。旧版把它们合并成一句「TCP 不通」，用户无法判断该换 IP 还是上代理。
- **证书链根因**：新增 `attribution.classify_chain_error()`，把链错误分成过期 / 自签 / 缺中间证书或私有 CA / 域名不匹配等，写入 `TlsResult.chain_issue` 并在补充信息里给出对应处置（服务端配置问题改 hosts 无法解决）。
- **CNAME 链**：`dns.parse_response()` 顺带读出答案段的 CNAME 目标，存入 `DnsResult.cnames`，报告里给出「www → canonical」链，用于识别解析被导向怪 IP；零额外请求。

### 诊断旁证（不参与判定）

- **解析链核对**：HTTP 探针是「连候选 IP + Host 头」，绕过浏览器实际解析链。成功路径上用系统解析器再解一次（`Report.dns_recheck`），若浏览器此刻会走到不同 IP 则明确提示。这正是「工具说通、浏览器打不开」盲区的直接修补。
- **IPv6 happy-eyeballs**：双栈站点 IPv6 不通、IPv4 通时，提示浏览器会先试 IPv6 再回落 IPv4，首连可能多等几秒（`Report.happy_eyeballs`）。
- **丢包抽样**：成功路径上做 4 次短超时 TCP 建连，统计丢包率与平均 RTT（`Report.packet_loss`），作为链路抖动的旁证，预算不足时静默跳过。
- **80 端口回退**：443 全不通时对首个候选 IP 补测 80 端口（`ProbeResult.port80`），站点只在 80 提供服务时能看出来了；无 TLS 证书，不验证真身、不改判定。
- Markdown / HTML（含 GUI 精简模式）新增「诊断旁证」段，明确标注「不参与判定」。

### 测试套件硬化

- **端到端集成测试**：本地自签 HTTPS 服务器 + 真 socket / TLS 握手 / HTTP 响应，覆盖 probe.py 三大核心函数与 analyze 全链路（此前是最大盲区）。
- **版本一致性断言**：`pyproject.toml` 版本必须与 `__init__.py` fallback 一致，防历史上「打包版本还是旧号」的回归。
- **故障注入**：hosts 原子写入在 `os.replace` 抛错时原文件必须完好、临时文件必须清理。
- **渲染快照 / Schema 兼容 / 属性测试 / 并发取消**：固定种子模糊 DNS 报文解析、RFC 6125 匹配不变量、旧 schema JSON 渲染兼容、并发探测中途取消不泄漏。
- `schema_version` 5 → 6（新增字段）。测试 233 → **263** 项，ruff 全过。

## 2.0.4 — 2026-11-23

基于三份真实检测报告（`v.xl02.eu.cc` / `github.com`）做的能力补齐，判定树与退出码语义均未改动，只增强证据采集与呈现。

### 抖动检测补全：HTTP 阶段重新握手反证

基于 14:53 的 `github.com` 报告补上最后一处漏报：

- **场景**：同一 IP 主探测 TLS 握手成功、证书匹配，但 HTTP 阶段（`http_probe` 重新建 TCP + TLS）报「TLS 建立失败：handshake operation timed out」。这是链路间歇性丢包的铁证，但当时备用域名全部可用，旧逻辑只比对 `alt_domains`，漏掉了这条反证 —— 结论仍被写成稳定的 `HTTP_NO_RESPONSE` + 强证据。
- **修复**：`_detect_flakiness()` 增加一路只对已有结果做交叉比对的反证来源 —— 同一 IP 主探测握手成功、HTTP 阶段重新建连/握手失败即记入 `flaky_evidence`，零额外网络请求。TLS 成功后的「等待响应超时」「未收到字节」等 HTTP 层现象不算反证，避免误报。
- 判定树与退出码语义不变，只降证据强度、附可核对反证。新增 `tests/test_flakiness.py` 4 项，总计 233 项。

### GUI 结果区精简

按用户反馈「内容太多，要求简化明了」，GUI 显示与导出报告分流：

- **界面显示精简版**：`render_html(compact=True)` 保留全部段落，只把长句压成一行 —— 依据留结论 + 一句硬证据（SNI 对照 / 证书确认 / 污染），hosts 建议去重复的代理话术，证据强度去掉复述依据的 note，证书归属的括号解释压短，阻断点不再显示英文枚举。
- **导出报告不受影响**：GUI 导出按钮与 CLI 的 HTML 输出仍用默认完整版，留档证据一字不丢。
- 纯渲染层改动，判定树与 JSON 结构不变；新增 `tests/test_compact_html.py`（7 项）。

### 抖动识别与 hosts 现状建议

基于真实报告（同一 IP 在主探测 TLS 成功、备用域名探测超时）暴露的问题，判定树未改动：

- **链路抖动检测**：同一 IP 在不同探测阶段得出相反结论时，记录可核对的反证，把证据强度降为 weak、headline 改为「响应不稳定」，并给出独立的抖动警告。避免把间歇性丢包写成稳定的应用层阻断（原 `HTTP_NO_RESPONSE` 标签会误导）。零额外网络请求，只做已有结果的交叉比对。
- **hosts 现状分支**：`HTTP_NO_RESPONSE` 层不再无条件说「不要改 hosts」。当本机已有该域名条目时，明确指出哪些条目当前 TLS 失败、hosts 优先于 DNS 会覆盖正常解析，并建议先清理再复测；`fix_hint` / `cli_hint` 同步（`sitecheck hosts --restore`）。
- **证据强度文案修正**：`HTTP_NO_RESPONSE` 的探针已通过证书匹配，证据强度改为 strong 并注明「目标身份已确认」，不再套用兜底文案「未做证书级交叉验证」。
- **备用域名采样标注**：每个域名只探测一次，报告中明确提示「不可用可能是暂时抖动，建议复测」，详情也标注单次采样。
- `Report` 新增 `flaky_evidence` 字段，JSON `schema_version` 升至 5。

### 证书备用域名发现

- 从已抓取的 TLS 证书 SAN 里筛出**同一站点的备用域名**，逐个轻量探测（系统解析 → TLS → HTTP），在报告里标出「可用 / 不可用 / 无法判定」，并汇总可用的备用地址。
- **共享证书过滤**：实测 `www.baidu.com` 的证书挂了 53 条 SAN，含 `baifubao.com`、`apollo.auto`、`dwz.cn` 等跨品牌域名。只保留与目标存在共同注册域的域名；通配符、IP 字面量、托管平台兄弟页（`foo.github.io` vs `bar.github.io`）一律排除。报告里不会把陌生品牌当备用地址推荐。
- 只在握手成功、拿到证书时才有数据；SNI 被切断的站点拿不到证书，该区块自然不出现——不猜、不编造备用地址。
- 探测超时的域名保留为「无法判定」，不静默丢弃。最多 4 个，总耗时受整体预算约束。
- JSON `schema_version` 升到 4（新增 `alt_domains` 字段）。

### 报告可信度与呈现优化

基于真实检测报告（SNI 阻断场景）暴露的问题做的优化，判定树本身未改动：

- **修复自相矛盾**：报告顶部不再对失败场景笼统写「真实 IP 未能确认」——拆成「证书归属」与「解析一致性」两个维度，明确「拿不到证书 ≠ IP 不存在 ≠ DNS 有问题」。
- **结论标注证据强度**：strong / moderate / weak 三档，证书匹配或对照实验为强证据，证据不完整时明确提示复测，不再把推断当已证实。
- **SNI 对照实验**：TCP 通但 TLS 被切断时，用无关域名对同一 IP 再握手一次。换 SNI 能通即证实是域名级阻断（而非 IP / 路径级），把 `TLS_BLOCKED` 从推断升级为可验证结论。
- **IPv6 归因**：探测本机是否有 IPv6 出口；没有时明确标注 AAAA「不可达」是环境限制，不是站点问题。
- **CDN 归属识别**：识别 Cloudflare / GitHub Pages / Fastly 的 Anycast 段，按 CDN 名去重后提示「换 IP 无效」的具体原因。
- **命令与报告分离**：`fix_hint`（纯动作，报告/GUI 共用）与 `cli_hint`（含命令，仅 CLI 终端）分开。修复 GUI 里显示 `--report / --json` 却在界面无法输入的问题；SNI/TCP 阻断不再给出误导性的 `--ip` 命令。
- **补充信息按层过滤**：失败层不再输出「DNS 延迟最快…」这类优化建议（与「换 IP 无效」结论矛盾），只保留诊断信息；标题从「优化建议」改为中性的「补充信息」。
- **DoH 错误归因**：错误格显示具体原因（如 HTTP 400 / 连接失败），不再只写「错误」；慢 DNS（≥1s）标注「响应缓慢」。
- JSON `schema_version` 递增到 3（新增 `sni_control` / `ipv6_outbound` / `cli_hint` / `confidence` 字段）。

### 远端解析与本机解析分区呈现

- 逐 IP 探测的来源列把 DoH 给的 IP 单独标为「远端 DoH」，不再和 UDP 解析混成一个「解析」——两者给出不同 IP 时一眼可辨。
- Markdown / HTML 报告的「DNS 解析」拆成「本机（UDP）」与「远端（DoH，加密查询）」两段，JSON 的 `transport` 字段原本就有、无需改动。
- 判定逻辑与探测顺序零改动：远端 IP 仍只是候选，必须过证书校验才算真实 IP。
- 实测确认：通用 hosts 情报源（racaljk / gfw_HOSTS 等）在当前网络不可达，GitHub520 类源只覆盖 GitHub 域名，故不新增静态源。

## 2.0.3 — 2026-11-17（对标同类项目后的能力补齐）

按全网对标结果补齐工程化短板，判定树本身未改动。

### 域名族核验 `family`（本轮追加）

- **`sitecheck family github`**：一次发现并轻量核验 GitHub 全部 40 个关联域名（主站 / API / Raw / 下载 / 图片 / 头像 / 静态资源 / Copilot / S3 等），按分组列出状态。解决"只修主站、图片下载照样挂"的问题。
- **权威清单**：域名来自 GitHub520，是否适合固定 hosts 由 GitHub 官方 meta API 的 web/api/git/pages 段反查判定 —— 31 个自有段域名可固定，9 个第三方 CDN（S3 / Fastly / Azure）只检测不写入。
- **`--apply-hosts` 批量写入**：把检测到已验证真实 IP 的域名批量写入 hosts，先展示完整改动计划、逐域名备份、写入后统一刷新缓存；CDN 域名自动排除。
- 轻量检测路径不跑完整判定树，每个域名只做证书校验，避免 40 个域名各跑 9 次 DNS 触发限流。

### 两个打包崩溃修复（本轮追加）

- **证书降级校验误判**：`getpeercert()` 在 `CERT_NONE` 下返回空字典，导致严格链校验失败后所有 IP 被误判"无 CN、证书不匹配"→ 假 DNS 污染。改为从 DER 解码证书，CN/SAN 正常读出。
- **windowed 无控制台崩溃**：GUI 提权写入 hosts 时 `sys.stdout` 为 `None`，`isatty()` 抛 `AttributeError`。所有标准流方法调用加空值兜底。

### 新能力

- **`--watch` 持续监控**：周期性复检并记录状态变化时间线，带抖动抑制（连续 N 次同状态才确认变化）和有界事件列表；`--watch-json` 导出时间线。只观察，不自动改 hosts。
- **`--profile <名字>` 服务画像**：并发检查一个服务的多条链路（内置 github：主站 / API / Raw / 下载），给出聚合结论。任何一条证据不足时整体判无法判定，不报含糊的"部分可用"。
- **远程候选 IP 源**：DNS 被污染时本机解析结果全是假的，现在额外从远程 hosts 情报源（默认 GitHub520，可用 `SITECHECK_REMOTE_HOSTS_URL` 覆盖）取候选；仍须通过证书校验才算真实 IP，源不可达时静默降级并做负缓存。
- **语义化退出码**：`0` 通、`2` 参数错、`3` 无法判定、`4` 报告写入失败、`10–19` 按阻断点分层、`20` 部分可用；旧脚本只判断成功/失败的行为不变。
- **结论带 `fix_hint`**：每条判定附"下一步具体动作"，与 `evidence`（为什么这么判）分开，贯穿 Markdown / JSON / HTML / GUI。
- **JSON `schema_version`**：字段含义变化时才递增，当前为 2。

### 工程改动

- hosts 读写跨平台适配：路径、备份目录、占用判定、DNS 刷新命令按平台分派；Windows 行为与 v2.0.x 完全一致。
- 测试总数增至 182 个，全部不依赖网络。

## 2.0.2 — 2026-11-16

修复 hosts 写入在开发模式下的提权链路问题。

### 写入 hosts 更稳

- **提权重启不再跑错命令**。v2.0.1 的 `relaunch_as_admin` 只按 `sys.executable`
  拼参数：打包成 exe 时可用，但源码运行或 pip 启动器场景下会变成
  `python.exe hosts --write ...`，被解释器当成脚本路径，报
  `can't open file 'hosts'`。现在按运行形态解析真正的 CLI 入口 ——
  打包走程序自身，解释器走 `-m sitecheck.cli`，启动器转调同目录的 `sitecheck.exe`。
- **区分"文件被占用"与"权限不足"**。Windows 上 hosts 被杀毒软件或其他 hosts
  工具占用时同样抛 `WinError 5`，原先一律提示"需要管理员权限"，会让人反复提权
  也解决不了。现在 `WinError 32`、或已提权仍报 `WinError 5` 时明确提示文件被占用，
  并说明 hosts 未被改动、备份在哪里。

## 2.0.1 — 2026-10-29

修复 v2.0.0 发布后暴露的几处判定与工程问题，并把安装包体积压掉一半。

### 判定更可靠

- **取消 / 超时不再产生负面结论**。探测被中断时，未跑完的 IP 一律不参与判定，
  结论固定为 `INCONCLUSIVE` 并说明"证据不完整"，不会把"没测到"说成"不通"。
- **直连 TCP/TLS 全失败时也做代理对照**。v2.0.0 只在"证书匹配但 HTTP 无响应"时试代理，
  导致"必须走代理"的环境永远判不出 `PROXY_REQUIRED`；现在直连失败就会抽最多两个 IP 经代理复测，
  并在依据里写明直连卡在哪一层（TCP 超时 / TLS 被切断等）。
- **控制组解析不再单点依赖**。UDP 被拦时，控制组依次回退到系统解析和 DoH；
  控制组自身 TLS 失败时再走代理复测，避免整机误判为"出网不可信"。
- **`NO_PROXY` 命中的目标跳过代理对照**；PAC 代理在报告中标注"仅展示，不参与探测"。
- ALPN 提示不再暗示 HTTP 探测走了 HTTP/2 —— 探测固定按 HTTP/1.1 发起。

### 检测可控

- 新增整体时限 **45 秒**（`--deadline` 可调，0 表示不限）。每个阶段按剩余预算裁剪，
  避免多层同时超时把一次检测拖到分钟级。
- GUI 单站检测新增「取消」按钮；批量停止会立即传递给当前域名。中断原因显示在横幅、状态栏和日志里。

### 修复 hosts 备份数据丢失

- 连续写 hosts 时备份名精确到毫秒仍会撞名，后一次直接覆盖前一次；裁剪又按 mtime 排序，
  快速 apply→restore 时可能把正在还原的备份一并删掉。现在备份名带微秒时间戳并带冲突重试，
  裁剪按文件名倒序且保护正在使用的备份文件。

### 体积减半

- PyInstaller 的 PyQt5 hook 会把 Quick / Qml / 软件 OpenGL 整套复制进产物，即使模块已排除。
  打包后新增定向裁剪：去掉 `opengl32sw.dll`、ANGLE、Qt5Quick/Qml、无用插件与 Qt 翻译。
  **安装目录 92MB → 45.5MB，发布 zip 38MB → 18.4MB**。纯 QtWidgets 栅格绘制不受影响，
  启动与检测实测正常。

### 工程化

- Windows 打包脚本在 cp1252 输出环境（GitHub Actions）打印中文会直接崩溃，v2.0.0 的 Release
  流程因此失败。构建脚本与 workflow 统一改用 UTF-8，子进程同样带 `PYTHONUTF8=1`。
- 新增调度层测试，覆盖取消、不限时、超时原因与回调异常。

## 2.0.0 — 2026-10-29

首个重构版本。v1.0 的判定思路是对的，但大量结论没有真正落到代码里：控制组算出来了却不参与判定、
HTTP 收不到任何字节也被当成"反爬"、证书通配符匹配漏掉一个点导致误判。这一版把这些补上，
并把单文件拆成可测试的包。

### 判定更可信

- **控制组真正参与判定**。v1.0 里控制组只被打印、从不参与结论；现在控制组全部不通时直接判
  `INCONCLUSIVE`（本机出网受限），不再把责任推给目标站点。
- **区分"反爬"和"链路不通"**。HTTP 结果拆成 `OK` / `REJECT` / `NO_RESPONSE` / `MALFORMED`。
  一个字节都没收到（`NO_RESPONSE`）是链路问题，不是反爬，两者处理方式完全不同。
- **新增 `PROXY_REQUIRED`**。直连不通、经代理可访问时，明确指出问题在本机代理配置，而不是让人去改 hosts。
- **证书 SAN 匹配按 RFC 6125 修正**。v1.0 用 `host.endswith(name[2:])` 匹配通配符，漏掉了点，
  导致 `*.example.com` 会命中 `evilexample.com`。实测 3 个反例全部误判为"证书匹配"。

### 快了一个数量级

- DNS 解析、控制组校验、逐 IP 探测全部并发，探测再分两阶段（先并发 TCP 筛掉死的，再并发做 TLS + HTTP）。
  同一场景 v1.0 实测 53 秒，现在能直连的站点 2~4 秒。
- 分层超时：TCP 4 秒 / TLS 6 秒 / HTTP 6 秒 / 代理对照 4 秒。各层该等多久本来就不一样，共用一个 8 秒既慢又粗糙。
- 站点被黑洞（TCP 通但 HTTP 一个字节不回）时最坏约 16 秒——这段等待省不掉，它正是"服务端慢"和
  "链路被切断"的分界线。

### 探测覆盖更全

- 支持 AAAA 记录与 CNAME 链。
- DoH 强制不走代理：加密 DNS 和普通 DNS 必须走同一条路径，否则"两者结果不同 = 污染"这个推论不成立。
- 证书链不可信（自签 / 私有 CA）时降级重试，只取证书内容判 SAN 并标注"链不可信"，而不是直接放弃。
- 控制组不再硬编码 IP。v1.0 把 GitHub 的 IP 写死在代码里，那个 IP 早已失效，控制组形同虚设。

### 工程化

- 单文件 `sitecheck.py`（746 行）拆成 `src/sitecheck/` 包：`models` / `dns` / `proxy` / `probe` /
  `verdict` / `orchestrator` / `hosts` / `audit` / `dnsbench` / `render` / `cli`。
- `verdict.py` 保持零 IO（不 import socket/ssl/urllib），判定树因此可以被完整单测。
- 84 个离线单元测试，全部不依赖网络。
- GitHub Actions：CI 覆盖 Linux/Windows × Python 3.10/3.12/3.13；打 tag 自动打包并发布。
- 删除 6 个遗留脚本，移除所有硬编码的本机绝对路径。
- `dist/` 不再入库（原来 98MB 二进制躺在仓库里）。

### 界面与报告

- 窗口可缩放（v1.0 是固定尺寸）；进度条确定化；日志与结果分栏。
- 新增批量检测标签页，一次输入多个域名，结果表格可导出 CSV。
- 报告支持 Markdown / JSON / HTML 三种格式。
- hosts 备份移到 `%LOCALAPPDATA%\sitecheck\backups`，保留最近 10 份，新增 `hosts --restore` 一键回滚。
- 修复打包为无控制台程序后中文输出乱码的问题。

### 不兼容变更

- 模块结构由单文件改为 `src/sitecheck` 包，作为库引用时 import 路径全部变化。
- **命令行用法保持兼容**：`sitecheck github.com` 仍然可用，不带子命令时等价于 `sitecheck check github.com`。

## 1.0 — 2026-10-01

首个公开版本：CLI + PyQt5 图形界面，按 DNS / TCP / TLS / HTTP 逐层定位打不开的原因，
仅在 hosts 真能解决问题时才建议修改。
