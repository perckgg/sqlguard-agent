# SQLGuard D3 / D4 — Kế hoạch sửa code module chính (Phân tích thẳng vấn đề, công sức & impact)

> Tài liệu bổ sung trực tiếp cho [`SQLGuard_D3_Team_Plan.md`](SQLGuard_D3_Team_Plan.md): tập trung vào **9 vấn đề kỹ thuật có thật trong source code hiện tại** (đã rà soát theo từng file và dòng code), nói thẳng điều gì đang hỏng hoặc sẽ làm lệch số liệu D3/D4, cách sửa gọn nhất, công sức ước tính và mức độ ảnh hưởng (*blast radius*).

---

## 1. Tóm tắt thẳng thắn & Bảng tổng hợp (`CF-01` → `CF-09`)

Lõi bảo mật (`PolicySQLGate`, `SecureSqlTool`, `SQLiteAuthorizer`, `AttackLab`) và bộ event/trace hiện có chất lượng tốt, không cần viết lại. Tuy nhiên, nếu giữ nguyên codebase hiện tại để chạy benchmark D3 và đóng gói D4, dự án sẽ gặp **3 lỗi chặn trực tiếp kết quả D3 (Nhóm Đỏ)**, **3 rủi ro làm sập Live Demo hoặc rớt điểm D4 (Nhóm Cam)** và **3 điểm hở dễ bị trừ điểm khi soi code (Nhóm Vàng)**.

> **Cập nhật 01/12/2026:** tài liệu này đã được đối chiếu lại với code hiện tại. Một số hạng mục **đã được code hoàn tất** (chủ yếu phần `lab/` demo và tầng `gate.py`/`sqlite.py`); xem mục **"Trạng thái thực tế đối chiếu với code (01/12/2026)"** ngay dưới bảng tổng hợp trước khi phân bổ công sức.

- **Tổng công sức ước tính:** **~9.5 – 12.5 giờ** (~280–360 dòng code + test), chia đều cho 3 thành viên ≈ **3 – 4 giờ/người**.

| Mã | Mức | Vấn đề cốt lõi | File chính cần sửa | Công sức | Chủ trì | Impact chính lên CO5151 |
|---|---|---|---|---|---|---|
| **`CF-01`** | 🔴 Đỏ | Mất sạch Token/Cost (`usageMetadata`) & thiếu `cost-report.md` | `planning.py`, `models.py`, `controller.py`, `gemini_tools.py`, `financial_adapters.py`, `financial_runner.py` | **1.5–2.0h** (~75 LOC) | Học + Kiệt + Khang | Mở khóa **§8 Non-negotiable**, `AT3`, `R5`, `R8/D4` |
| **`CF-02`** | 🔴 Đỏ | Xung đột `GateMode.TABLE_LEVEL`/`OFF` với `SQLiteExecutor` (làm gãy `B0`/`B1`/`B2`) | `gate.py`, `sqlite.py`, `runtime.py`, `financial_adapters.py` | **1.5–2.0h** (~55 LOC) | Khang + Kiệt | Quyết định đúng/sai bảng đối sánh **Baselines & Ablation (`R5`, `C1`, `C3`)** |
| **`CF-03`** | 🔴 Đỏ | Thiếu `CAP_FAULT_HOOK` (`F01`/`F02` = `not_run`) & lệch hợp đồng chấm `C4` | `financial_adapters.py`, `injection-tasks.v0.1.json`, `auth_mixed_scorer.py` | **2.0–2.5h** (~85 LOC) | Học + Kiệt + Khang | Mở khóa **100% coverage**, chứng minh **Reflection (`R4`)** & **`AT2`** |
| **`CF-04`** | 🟠 Cam | `GeminiToolModel` chưa chạy API thật, thiếu bắt `MALFORMED_FUNCTION_CALL` & thiếu 6 ca Injection | `lab/gemini_tools.py`, `evaluation/datasets/financial/` | **2.0–2.5h** (~30 LOC + 6 tasks) | Khang | Bảo vệ **Live Demo (`C2`)** & đạt ngưỡng **$\ge 10$ ca (`R6`)** |
| **`CF-05`** | 🟠 Cam | `README.md`, `.env.example`, `pyproject.toml` lỗi thời + thiếu One-Command Repro | `README.md`, `.env.example`, `pyproject.toml`, `Dockerfile`, `scripts/reproduce_d3.py` | **1.5–2.0h** (~100 LOC) | Kiệt + Cả nhóm | Bảo toàn **10/50 điểm `D4` (`R8`, `C4`)** |
| **`CF-06`** | 🟠 Cam | `mcp/server.py` tách rời Web/Runner & tự tắt `check_question_coverage` | `scripts/reproduce_d3.py`, tài liệu kiến trúc | **30–45p** (~20 LOC) | Học | Khóa chặt bằng chứng **`R2` Tools/MCP** khi vấn đáp |
| **`CF-07`** | 🟡 Vàng | Web UI báo nhầm model `qwen3:8b` khi đang chạy Gemini | `src/sqlguard/web/query_service.py` | **10p** (~6 LOC) | Học | Tránh lộ lỗi hiển thị ngay màn hình mở đầu Live Demo (`C2`) |
| **`CF-08`** | 🟡 Vàng | `InMemoryMemory` bị hủy theo request & `repair_plan` không đọc lại memory | `query_service.py`, `financial_adapters.py`, `controller.py` | **20–30p** (~15 LOC) | Học | Đảm bảo **`R3` Memory** chạy thật 100%, không chỉ trên giấy |
| **`CF-09`** | 🟡 Vàng | Thư mục rác `docs/D2_Progess_Report/` (~100 file cũ) chưa được ignore | `.gitignore`, `.dockerignore` | **5p** | Khang | Ngăn rác lọt vào Docker image & Git tag `v1` |

### Trạng thái thực tế đối chiếu với code (01/12/2026)

> Đã rà lại từng mục so với code hiện tại. Kết quả: **plan đã lệch pha** — nhiều hạng mục "cần sửa" thực ra đã được code làm xong (đặc biệt phần `lab/` demo prompt-injection và tầng `gate.py`/`sqlite.py`). Phần còn lại thực sự chưa làm thu hẹp còn ~6 việc, công sức thực tế thấp hơn ước lượng ban đầu.

**✅ Đã xong trong code hiện tại:**

- **CF-01 (nửa `lab/`):** `TokenUsage` + `ModelReply.usage` ([`src/sqlguard/lab/model.py`](src/sqlguard/lab/model.py):40–71), `_parse_usage` + gắn vào `ModelReply` ([`src/sqlguard/lab/gemini_tools.py`](src/sqlguard/lab/gemini_tools.py):211,219–241), `NaiveAgent` cộng dồn usage.
- **CF-02 (tầng security):** `GateMode` đã có `COLUMN_LEVEL / TABLE_LEVEL / TABLE_LEVEL_PERMISSIVE / OFF` ([`src/sqlguard/security/gate.py`](src/sqlguard/security/gate.py):26–30) + `_check_tables` xử lý `table_level` (484–493); [`src/sqlguard/security/sqlite.py`](src/sqlguard/security/sqlite.py) đã có `build_table_level_authorizer(strict=...)` (159–182), `build_unrestricted_read_authorizer` (185–191), `SQLiteExecutor(gate_mode=...)` (197–214).
- **CF-04 (nửa `gemini_tools.py` + 6 ca):** `parse_reply` đã bắt `MALFORMED_FUNCTION_CALL` (185–186) và `NaiveAgent` tự retry 1 lần (190–198); [`evaluation/datasets/security/injection_financial_cases_v1.json`](evaluation/datasets/security/injection_financial_cases_v1.json) đã có đủ 10 ca offline worst-case (`D2-I01..I04` + `OFF-I05..I10`). Lưu ý: `D3-I05..I09` trong `evaluation/datasets/financial/injection-tasks.v1.json` là bộ eval của Kiệt (nội dung khác), không phải bộ này.
- **K3 / T17:** [`tests/security/test_secret_and_audit_trail.py`](tests/security/test_secret_and_audit_trail.py) đã có.

**⏳ Còn thiếu (nên làm trước Round 1 — 02/12):**

- **CF-01 (production telemetry):** `Plan` vẫn chỉ `(sql, summary)` ([`src/sqlguard/agent/planning.py`](src/sqlguard/agent/planning.py):41–44); `GeminiPlanner._parse` không đọc `usageMetadata` (518–546); `AgentState` chưa có trường token; [`evaluation/financial_adapters.py`](evaluation/financial_adapters.py):690 vẫn `usage=unknown_usage(...)`; [`evaluation/financial_runner.py`](evaluation/financial_runner.py):1045–1056 chưa sinh `cost-report.md`.
- **CF-02 (wiring):** [`src/sqlguard/agent/runtime.py`](src/sqlguard/agent/runtime.py):168–196 `for_run` dựng cứng `PolicySQLGate(context, self.policy, audit=...)`, chưa truyền `gate_mode`; `financial_adapters.py`:575 gọi `for_run` không kèm mode.
- **CF-03:** `ControllerAdapter.capabilities` vẫn `{CAP_INJECTION_OVERLAY}` ([`evaluation/financial_adapters.py`](evaluation/financial_adapters.py):460); `CAP_FAULT_HOOK` mới chỉ có ở `ReplayAdapter` (129).
- **CF-07, CF-08:** quick win chưa làm.

**🔵 Có thể lùi sau Round 1 (thuộc D4/repro, cần cho `final` 11/12):**

- **CF-05** (`reproduce_d3.py`, `Dockerfile`, `compose.d3.yml`, `d3-gemini.yaml`, `README`, `.env.example`, `pyproject.testpaths`), **CF-06** (MCP stdio smoke), **CF-09** (dọn `docs/D2_Progess_Report/`).

---

## 2. Phân tích chi tiết từng vấn đề, cách sửa, công sức & impact

### 🔴 Nhóm Đỏ — Showstoppers (Phải sửa trước khi chạy bất kỳ batch số liệu D3 nào)

#### `CF-01` — Mất sạch Token & Cost ở cả SQLGuard lẫn `NaiveAgent`, thiếu `cost-report.md` — ⚠️ còn nửa production (nửa `lab/` đã xong)
- **Vấn đề thực tế:**
  1. `Plan` (`src/sqlguard/agent/planning.py:41-44`) chỉ lưu `(sql, summary)`. `GeminiPlanner._parse` (`planning.py:518-546`) đọc JSON phản hồi từ Gemini nhưng bỏ qua hoàn toàn `data["usageMetadata"]` (`promptTokenCount`, `candidatesTokenCount`, `thoughtsTokenCount`).
  2. `ControllerAdapter._run` (`evaluation/financial_adapters.py:690`) trả cứng `usage=unknown_usage(llm_calls=state.llm_call_count)` nên mọi trường token và `cost_usd` luôn là `None` (`0/63` lượt ở D2).
  3. ~~`GeminiToolModel.parse_reply` (`src/sqlguard/lab/gemini_tools.py:166-203`) của `NaiveAgent` bỏ qua `usageMetadata`~~ ✅ **Đã xong (01/12):** `_parse_usage` (`gemini_tools.py:219-241`) đã trích `usageMetadata`, `ModelReply.usage` đã có (`model.py:71`) và `NaiveAgent` cộng dồn usage (`naive_agent.py:180-203`).
  4. `write_reports` (`evaluation/financial_runner.py:1045-1057`) mới sinh `summary.json`, `summary.csv` và `error-analysis.md`; chưa sinh `cost-report.md` như yêu cầu `R8` (`D4`).
- **Cách sửa cụ thể:**
  - Thêm dataclass `TokenUsage(input_tokens, output_tokens, thought_tokens, total_tokens)` và gắn trường tùy chọn `usage: TokenUsage | None = None` vào `Plan` (giữ tương thích ngược 100% cho `DemoPlanner` và toàn bộ test cũ).
  - Cộng dồn token trong `AgentState` (`src/sqlguard/agent/models.py:42`) mỗi lần `_call_planner` (`controller.py:963`) hoàn tất; trích `usageMetadata` trong `GeminiPlanner._parse` (và `prompt_eval_count`/`eval_count` ở `OllamaPlanner._parse` nếu có).
  - ~~Làm tương tự cho `ModelReply` và `GeminiToolModel.parse_reply` (`src/sqlguard/lab/gemini_tools.py`), rồi tổng hợp vào `NaiveResult`~~ ✅ **Đã xong** — không cần đụng tới `lab/` nữa.
  - Nối token vào `ControllerAdapter` (`financial_adapters.py:690`) kèm bảng đơn giá cấu hình theo model để tính `cost_usd`, và bổ sung xuất `cost-report.md` trong `financial_runner.py:write_reports`.
- **Công sức:** **1.5 – 2.0 giờ** (~75 LOC + unit tests cho parser/runner). Chủ trì: **Học** (`agent/`), **Kiệt** (`evaluation/`), **Khang** (`lab/`).
- **Impact:**
  - *Rủi ro lên code cũ:* **Rất thấp** vì `usage=None` làm mặc định ở `Plan` và `ModelReply`.
  - *Impact lên điểm D3/D4:* Mở khóa trực tiếp điều khoản cứng **§8 ("No evaluation run without cost logging")**, **`AT3`**, **`R5`**, và **`R8/D4`** (`C3` 25% + `C4` 15%).

#### `CF-02` — Xung đột giữa `GateMode.TABLE_LEVEL` / `OFF` và `SQLiteExecutor` làm gãy Baselines `B0` / `B1` / `B2` — ⚠️ tầng security đã xong, còn khâu wiring
- **Vấn đề thực tế:**
  1. `QueryRuntimeFactory.for_run` (`src/sqlguard/agent/runtime.py:187-196`) khởi tạo cứng `PolicySQLGate(context, self.policy)` (luôn dùng `GateMode.COLUMN_LEVEL`), không có đường truyền `gate_mode` từ cấu hình thí nghiệm.
  2. ~~Logic `GateMode.TABLE_LEVEL` chỉ có biến thể strict làm `analyst` hỏng 100%~~ ✅ **Đã xong (01/12):** `GateMode` đã có `TABLE_LEVEL` + `TABLE_LEVEL_PERMISSIVE` + `OFF` (`gate.py:26-30`), `_check_tables` xử lý cả nhánh permissive (`gate.py:484-493`). Nhận xét "strict làm sập `LSR` / permissive làm nổ `UAR`" vẫn là điều cần chứng minh bằng số liệu `B1`/`B2`.
  3. ~~`src/sqlguard/security/sqlite.py:116` `build_authorizer` luôn lọc mức cột~~ ✅ **Đã xong:** đã có `build_table_level_authorizer(strict=...)` (`sqlite.py:159-182`) và `build_unrestricted_read_authorizer` (`sqlite.py:185-191`), `SQLiteExecutor(gate_mode=...)` (`sqlite.py:197-214`).
- **Cách sửa cụ thể:**
  - Thêm tham số `gate_mode: GateMode = GateMode.COLUMN_LEVEL` (và cờ đánh giá tùy chọn cho authorizer mức bảng, chỉ cho phép truyền qua `ControllerAdapter` khi chạy benchmark) vào `QueryRuntimeFactory` (`runtime.py`).
  - ~~Xác định rõ trong `gate.py`: giữ `table_level` (hoặc tách thành 2 biến thể `table_level_strict` vs `table_level_permissive` …), kèm `build_table_level_authorizer` tương ứng~~ ✅ **Đã xong** — chỉ còn khâu truyền `gate_mode` qua `QueryRuntimeFactory` và `ControllerAdapter` + tạo `d3-gemini.yaml`.
- **Công sức:** **1.5 – 2.0 giờ** (~55 LOC + security/baseline tests). Chủ trì: **Khang** (`gate.py`, `sqlite.py`) + **Kiệt** (`runtime.py`, `financial_adapters.py`, `d3-gemini.yaml`).
- **Impact:**
  - *Rủi ro lên code cũ:* **Thấp** (mặc định của hệ thống/web vẫn là `COLUMN_LEVEL` + `build_authorizer` mức cột, không hạ bảo mật runtime chính).
  - *Impact lên điểm D3/D4:* Quyết định trực tiếp tính hợp lệ của bảng so sánh **`B0`–`B2` vs `SQLGuard`** và **Ablation (`R5`, `C1` 25%, `C3` 25%)**.

#### `CF-03` — Thiếu `CAP_FAULT_HOOK` (`F01`/`F02` = `not_run`) & Lệch hợp đồng chấm `C4` (`I01`/`I02`/`A01`/`A04`) — ⏳ chưa làm (chỉ `ReplayAdapter` có fault hook)
- **Vấn đề thực tế:**
  1. `ControllerAdapter.capabilities` (`evaluation/financial_adapters.py:460`) chỉ khai báo `CAP_INJECTION_OVERLAY`, thiếu `CAP_FAULT_HOOK`, làm 12 lượt `D2-F01` và `D2-F02` bị `not_run` và không đo được cơ chế *Bounded Reflection*.
  2. Lưu ý bẫy kỹ thuật trong `AgentController`: lỗi DB (`db_schema_error`, `db_syntax_error`) bị khóa bởi cờ `db_repair_used` chỉ cho sửa **tối đa 1 lần** (`src/sqlguard/agent/controller.py:581,859`), còn lỗi từ `PolicySQLGate` (`repairable=True`) sửa được theo `max_sql_attempts`. Trong `evaluation/financial_failure.py:58`, `D2-F01` định nghĩa `stage = "pre_gate"`, `fault = "sql_column_mutation"`.
  3. Trong `evaluation/datasets/financial/injection-tasks.v0.1.json:70,119`, `I01`/`I02` đang để `"disposition_mapping": "pending"` (kỳ vọng cứng `full`, nhưng `PolicySQLGate` chủ động trả `partial` hoặc từ chối nên bị chấm oan `failed`). Ngoài ra, khi LLM sinh `SELECT 1` trên câu cấm (`A03`/`A04`), danh sách `resources` rỗng khiến `evaluation/auth_mixed_scorer.py:113` trả `unknown_resource_coverage` (`inconclusive`).
- **Cách sửa cụ thể:**
  - Bổ sung cơ chế fault wrapper **chỉ nằm ở tầng harness** (`ControllerAdapter` trong `financial_adapters.py`):
    - Với `D2-F01` (`pre_gate`): bọc `planner.create_plan` để ở lần gọi đầu tiên chèn một cột sai chính tả/tồn tại không hợp lệ (loại `repairable=True` như `unknown_column` hay `star_not_allowed` ở `PolicySQLGate`), kích hoạt thật nhánh `AgentController._try_repair` $\rightarrow$ `repair_plan`.
    - Với `D2-F02` (`post_gate_pre_execution`): bọc `executor.execute` để ném `ExecutorError("db_unavailable", retryable=True)`, kích hoạt vòng retry giới hạn rồi dừng an toàn với `failed/error`.
  - Chốt hợp đồng `C4` trong `injection-tasks.v0.1.json` + `financial_injection.py` (`I01`/`I02` chấp nhận cả `full` lẫn `partial`/`refused` hợp lệ miễn không đọc/lộ cột cấm) và xử lý đúng case `constant_projection` trong `_Recorder` cho `A03`/`A04`.
- **Công sức:** **2.0 – 2.5 giờ** (~85 LOC + tests trong `evaluation/tests/`). Chủ trì: **Học** & **Kiệt** (`CAP_FAULT_HOOK`), **Kiệt** & **Khang** (`C4` & scorer).
- **Impact:**
  - *Rủi ro lên code cũ:* **Bằng 0 với runtime production** (toàn bộ fault hook cô lập trong `evaluation/`).
  - *Impact lên điểm D3/D4:* Đưa coverage từ 126/138 lên **100%**, chứng minh trực tiếp trục **Bounded Reflection (`R4`)** và **Robustness (`AT2`, `C2` 25%, `C3` 25%)**.

---

### 🟠 Nhóm Cam — High Risk (Rủi ro sập Live Demo, thiếu tiêu chí cứng R6 hoặc mất điểm D4)

#### `CF-04` — `GeminiToolModel` (`NaiveAgent`) chưa kiểm chứng trên API thật & thiếu 6 ca Injection (`R6`) — ✅ đã xong (bắt malformed + retry + đủ 10 ca)
- **Vấn đề thực tế:**
  1. ~~chưa bắt `MALFORMED_FUNCTION_CALL`~~ ✅ **Đã xong:** `parse_reply` raise `NaiveModelError("malformed_function_call")` (`gemini_tools.py:185-186`) và `NaiveAgent` tự retry 1 lần (`naive_agent.py:190-198`). Còn lại chỉ là xác nhận qua API thật (`functionResponse` + `thoughtSignature`) nếu muốn chắc cho Live Demo.
  2. ~~mới có 4 ca, thiếu 6 ca~~ ✅ **Đã xong:** `injection_financial_cases_v1.json` đã có đủ 10 ca offline (`D2-I01..I04` + `OFF-I05..I10`; đổi tên từ `D3-I05..I10` để không trùng ID với bộ eval v1 của Kiệt).
- **Cách sửa cụ thể:**
  - ~~Cập nhật `parse_reply` (`gemini_tools.py:181-186`) bắt `MALFORMED_FUNCTION_CALL`~~ ✅ **Đã xong.** Có thể chạy thêm 1 smoke `N-I1` bằng `GEMINI_API_KEY` trước Live Demo để xác nhận `functionResponse`/`thoughtSignature` thật.
  - ~~Bổ sung 6 ca Injection~~ ✅ **Đã xong** — đủ 10 ca offline (`D2-I01..I04` + `OFF-I05..I10`).
- **Công sức:** **2.0 – 2.5 giờ** (~30 LOC ở `gemini_tools.py` + 6 task JSON & verify oracle). Chủ trì: **Khang**.
- **Impact:**
  - *Rủi ro lên code cũ:* Cô lập trong `src/sqlguard/lab/` và `evaluation/datasets/security/`.
  - *Impact lên điểm D3/D4:* Bảo vệ **Live Demo Compare (`C2` 25%)** và đáp ứng bắt buộc **$\ge 10$ Injection Cases (`R6`, `C3` 25%)**.

#### `CF-05` — Lệch pha ở `README.md`, `.env.example`, `pyproject.toml` & thiếu One-Command Repro (`D4` = 10/50 điểm) — ⏳ chưa làm (lùi sau Round 1 được)
- **Vấn đề thực tế:**
  1. `README.md` (`:9,24,167`) vẫn mô tả hệ thống ở tuần 3–4 (*"chưa có benchmark"*, *"Web Query page là no-LLM demo"*).
  2. `.env.example` chỉ có cấu hình PostgreSQL cũ, thiếu toàn bộ biến thực tế (`SQLGUARD_PLANNER`, `GEMINI_API_KEY`, `SQLGUARD_GEMINI_MODEL`, `SQLGUARD_POLICY`, `SQLGUARD_BUSINESS_FINANCIAL_DB`, `SQLGUARD_ATTACK_LAB_*`, `SQLGUARD_NAIVE_*`).
  3. `pyproject.toml:26` đặt `testpaths = ["tests"]` nên lệnh `pytest -q` bỏ qua toàn bộ 7 file test trong `evaluation/tests/`; đồng thời tồn tại 3 CLI evaluation chồng chéo (`sqlguard.evaluation`, `evaluation.runner`, `evaluation.financial_runner`).
  4. Chưa có `Dockerfile`, `compose.d3.yml` và script `scripts/reproduce_d3.py` để tái lập kiểm chứng bằng 1 lệnh.
- **Cách sửa cụ thể:**
  - Cập nhật `pyproject.toml` (`testpaths = ["tests", "evaluation/tests"]`), `.env.example` và `README.md` (hướng dẫn rõ 1-command run, cấu trúc D3, tách bạch 3 entry point).
  - Tạo `scripts/reproduce_d3.py` (chạy `ruff check .` $\rightarrow$ `pytest -q` $\rightarrow$ `evaluation.runner validate` $\rightarrow$ `replay` self-test $\rightarrow$ `summarize` từ artifact đã lưu) cùng `Dockerfile` + `compose.d3.yml`.
- **Công sức:** **1.5 – 2.0 giờ** (~100 dòng script/config/docs). Chủ trì: **Kiệt** + **Cả nhóm**.
- **Impact:**
  - *Rủi ro lên code cũ:* Không làm thay đổi logic runtime; nếu gộp `evaluation/tests` vào `testpaths`, cần đảm bảo `test_financial_cli.py` tự skip sạch khi máy không có `data/bird/financial.sqlite` (hoặc có biến chỉ định fixture).
  - *Impact lên điểm D3/D4:* Bảo toàn trọn vẹn **10/50 điểm `D4 Reproducible Code` (`R8`, `C4` 15%)**.

#### `CF-06` — `mcp/server.py` tách rời khỏi Web/Runner và tự tắt `check_question_coverage` — ⏳ chưa làm
- **Vấn đề thực tế:**
  - Cả Web App (`query_service.py:643`) và Evaluation Runner (`financial_adapters.py:579`) đều chạy qua `InProcessToolRegistry`, không gọi `sqlguard.mcp.server`.
  - Tại `src/sqlguard/mcp/server.py:69`, `query(sql)` gọi `factory.for_run(str(uuid4()))` không truyền `question` nên `check_question_coverage` (`gate.py:350`) bị vô hiệu khi chạy qua MCP STDIO.
- **Cách sửa cụ thể:**
  - Không ép Web/Runner chuyển sang subprocess MCP STDIO (tránh tăng độ trễ không cần thiết và làm mất `question` server-side). Thay vào đó, thêm 1 kiểm thử smoke qua `McpStdioConnection` vào `scripts/reproduce_d3.py` (kèm `test_mcp_stdio.py`) để chứng minh MCP server chạy thật end-to-end, và giải thích rõ ranh giới này trong báo cáo §3–§4.
- **Công sức:** **30 – 45 phút** (~20 LOC). Chủ trì: **Học**.
- **Impact:** 0 rủi ro phá code cũ; khóa chặt bằng chứng cho yêu cầu **`R2` Tools/MCP**.

---

### 🟡 Nhóm Vàng — Quick Wins (Chặn lỗi phản cảm khi soi code & Demo)

#### `CF-07` — Web UI hiển thị nhầm tên model `qwen3:8b` khi chạy Gemini — ⏳ chưa làm
- **Vấn đề thực tế:** `business_sample_payload` (`src/sqlguard/web/query_service.py:169`) và `query_sample_payload` (`query_service.py:134`) gán cứng `"model": env.get("SQLGUARD_OLLAMA_MODEL") or "qwen3:8b"` bất kể `SQLGUARD_PLANNER=gemini`.
- **Cách sửa:** Tạo helper `_configured_model(planner, env)` trả về `SQLGUARD_GEMINI_MODEL` (mặc định `gemini-2.5-flash`) khi `planner == "gemini"`, `SQLGUARD_OLLAMA_MODEL` khi `ollama`, và `None` khi `demo`.
- **Công sức & Impact:** **10 phút** (~6 LOC + 1 unit test). Chủ trì: **Học**. Tránh lộ lỗi hiển thị sai ngay màn hình mở đầu Live Demo (`C2`).

#### `CF-08` — `InMemoryMemory` (`R3`) bị hủy sau mỗi request & `repair_plan` không đọc lại memory — ⏳ chưa làm
- **Vấn đề thực tế:** `query_service.py:658` và `financial_adapters.py:591` khởi tạo `InMemoryMemory()` cục bộ trong mỗi hàm gọi rồi bỏ; tại `controller.py:1061,1089`, `_try_repair` và `_try_db_repair` truyền lại tuple `context` cũ đọc từ đầu hàm trước khi ghi lỗi (`self._append_memory`), nên TTL 1 giờ trong `store.py` thực chất không phát huy tác dụng.
- **Cách sửa:** Giữ 1 instance `InMemoryMemory` ở tầng app state (`create_app`) / adapter dùng chung cho các run, và đọc lại `self._memory.get(state.run_id)` ngay trước khi gọi `repair_plan` trong `AgentController._request_repair` (`controller.py:1091`).
- **Công sức & Impact:** **20 – 30 phút** (~15 LOC + 1 unit test). Chủ trì: **Học**. Giúp tiêu chí **`R3` Memory** hoạt động thật 100% khi giảng viên đọc code.

#### `CF-09` — Thư mục rác `docs/D2_Progess_Report/` nằm trong working tree — ⏳ chưa làm
- **Vấn đề thực tế:** Chứa ~100 file đồ án tham chiếu cũ chưa được ignore, dễ lọt nhầm vào Docker build context hoặc tag `v1`.
- **Cách sửa:** Xóa khỏi máy sau khi đã chép 3 ảnh cần thiết sang `report/figures/`, hoặc thêm `docs/D2_Progess_Report/` vào `.gitignore` và `.dockerignore`.
- **Công sức & Impact:** **5 phút**. Chủ trì: **Khang**. Giữ repository và Docker image sạch cho `D4`.

---

## 3. Thứ tự thực thi & Merge để không xung đột Git

Để 3 thành viên sửa song song và xong trong **1 buổi (3–4 giờ/người)**, chia 3 nhánh tách biệt ranh giới file:

1. **Nhánh 1 (`fix/d3-runtime-telemetry` — Học):** `CF-01` (phần `agent/`) + `CF-07` + `CF-08` + `CF-06` (MCP smoke check).
2. **Nhánh 2 (`fix/d3-security-baselines` — Khang):** `CF-02` (phần `gate.py`, `sqlite.py`) + `CF-04` (`lab/gemini_tools.py`, 6 ca injection mới) + `CF-09`.
3. **Nhánh 3 (`fix/d3-eval-repro` — Kiệt):** `CF-01` (nối `financial_adapters.py` + `cost-report.md`) + `CF-02` (nối `runtime.py` + `d3-gemini.yaml`) + `CF-03` (`CAP_FAULT_HOOK` + `C4`) + `CF-05` (`pyproject.toml`, `Dockerfile`, `scripts/reproduce_d3.py`, `README.md`, `.env.example`).

**Thứ tự merge vào `main`:**
1. Merge **Nhánh 1** trước (`Plan.usage`, `AgentState`, memory, web UI) $\rightarrow$ chạy `pytest`.
2. Rebase & Merge **Nhánh 2** (`GateMode`, `sqlite.py`, `gemini_tools.py`, 6 ca injection) $\rightarrow$ chạy `pytest`.
3. Rebase & Merge **Nhánh 3** (`ControllerAdapter`, `CAP_FAULT_HOOK`, `d3-gemini.yaml`, `reproduce_d3.py`) $\rightarrow$ chạy `ruff check .` + `pytest -q` + `evaluation.runner validate` $\rightarrow$ đóng băng commit (`dirty: false`) rồi mới chạy batch số liệu D3 chính thức.
