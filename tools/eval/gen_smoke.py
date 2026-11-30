#!/usr/bin/env python3
"""生成公开合成冒烟集（tools/eval/smoke.jsonl + dataset.json + review.json 草案）。

设计约束（见 openspec/changes/add-eval-harness/design.md §3）：

* 确定性：固定 ``SEED``，不使用 ``random`` 模块、不读取本机任何文件或环境配置，
  同 seed 逐字节同输出。
* 全部文本来自本脚本内的审定模板；gold 恰好 200 个实体，controls 独立计数。
* 初始 ``review_status=pending``，复核由真实人工完成，CLI 不得代填。

用法::

    python tools/eval/gen_smoke.py [--out DIR]
"""

from __future__ import annotations

import argparse
import json
import os

SEED = 20261127
VERSION = "ds-v0.1.0"

# 生成时（2026-11-27）的实际检测版本，来自 ldm_detector::DETECTOR_VERSION /
# ldm_detector::rules_checksum() / ldm_core::normalize::NORMALIZATION_VERSION。
DETECTOR_REVISION = 1
RULES_CHECKSUM = "4734364531920050241"
NORMALIZATION_VERSION = 1

EVAL_SCHEMA_VERSION = "1"
GENERATOR_VERSION = "1"
ANNOTATION_GUIDE_VERSION = "1"
GENERATED_AT = "2026-11-27"

DIAG_PHRASES = [
    "2型糖尿病",
    "原发性高血压",
    "急性上呼吸道感染",
    "慢性胃炎",
    "高脂血症",
    "冠心病",
    "支气管哮喘",
    "甲状腺功能亢进症",
    "骨质疏松症",
    "缺铁性贫血",
]

SYNTHETIC_NAMES = ["张三", "李四", "王五", "老李"]

FULLWIDTH = str.maketrans("0123456789", "０１２３４５６７８９")


# ---------------------------------------------------------------- 确定性 RNG


class Rng:
    """线性同余生成器：跨平台、跨 Python 版本逐字节可复现。"""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFF

    def next(self) -> int:
        self.state = (self.state * 1664525 + 1013904223) & 0xFFFFFFFF
        return self.state

    def below(self, n: int) -> int:
        return self.next() % n


# ---------------------------------------------------------------- 校验位


GB_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
GB_CHECK = "10X98765432"


def gb11643_check(body17: str) -> str:
    total = sum(int(c) * w for c, w in zip(body17, GB_WEIGHTS))
    return GB_CHECK[total % 11]


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_complete(prefix: str) -> str:
    """给 15 位前缀补出第 16 位使 Luhn 成立。"""
    for d in range(10):
        if luhn_ok(prefix + str(d)):
            return prefix + str(d)
    raise AssertionError("luhn completion failed")


def luhn_break(digits: str) -> str:
    """把校验位改成不合法（保证与原值不同）。"""
    head = digits[:-1]
    for d in range(10):
        candidate = head + str(d)
        if not luhn_ok(candidate):
            return candidate
    raise AssertionError("no invalid luhn variant")


# ---------------------------------------------------------------- 值构造


def make_phones(rng: Rng, count: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    while len(out) < count:
        suffix = rng.below(1_000_000)
        digits = "13800%06d" % suffix
        if digits in seen:
            continue
        seen.add(digits)
        out.append(digits)
    return out


def make_idcards(rng: Rng, count: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    while len(out) < count:
        year = 1950 + rng.below(50)
        month = 1 + rng.below(12)
        day = 1 + rng.below(28)
        seq = "%03d" % (1 + rng.below(999))
        body = "990101%04d%02d%02d%s" % (year, month, day, seq)
        value = body + gb11643_check(body)
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def make_bankcards(rng: Rng, count: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    while len(out) < count:
        body = "9999%011d" % rng.below(100_000_000_000)
        value = luhn_complete(body)
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


# ---------------------------------------------------------------- 用例装配


def make_case(case_id: str, text: str, value: str, ty: str) -> dict:
    char_start = text.index(value)
    start = len(text[:char_start].encode("utf-8"))
    end = start + len(value.encode("utf-8"))
    return {
        "id": case_id,
        "domain": "generic",
        "lang": "zh",
        "text": text,
        "gold": [{"type": ty, "start": start, "end": end}],
        "controls": [],
    }


def make_control_case(case_id: str, text: str, value: str, ty: str, intent: str) -> dict:
    char_start = text.index(value)
    start = len(text[:char_start].encode("utf-8"))
    end = start + len(value.encode("utf-8"))
    return {
        "id": case_id,
        "domain": "generic",
        "lang": "zh",
        "text": text,
        "gold": [],
        "controls": [{"type": ty, "start": start, "end": end, "intent": intent}],
    }


def build() -> tuple[list[dict], list[dict]]:
    rng = Rng(SEED)
    gold_cases: list[dict] = []
    control_cases: list[dict] = []

    def gold(text: str, value: str, ty: str) -> None:
        case_id = "g%03d" % (len(gold_cases) + 1)
        gold_cases.append(make_case(case_id, text, value, ty))

    def control(text: str, value: str, ty: str, intent: str) -> None:
        case_id = "g%03d" % (len(gold_cases) + len(control_cases) + 1)
        control_cases.append(make_control_case(case_id, text, value, ty, intent))

    # --- PHONE 40：全角 / +86 / 3-4-4 各至少 3 例 ---
    phones = make_phones(rng, 40)
    for i, digits in enumerate(phones):
        if i < 3:
            surface = digits.translate(FULLWIDTH)
            text = "联系电话%s已登记。" % surface
        elif i < 6:
            surface = "+86 " + digits
            text = "客户手机%s请回拨。" % surface
        elif i < 9:
            surface = "%s-%s-%s" % (digits[0:3], digits[3:7], digits[7:11])
            text = "紧急联系人%s。" % surface
        else:
            surface = digits
            text = "来电号码%s已记录。" % surface
        gold(text, surface, "PHONE")

    # --- IDCARD 30（校验位合法）---
    for value in make_idcards(rng, 30):
        gold("证件号码%s已核验。" % value, value, "IDCARD")

    # --- BANKCARD 30（前 5 例 4-4-4-4 分隔，Luhn 合法）---
    for i, value in enumerate(make_bankcards(rng, 30)):
        if i < 5:
            surface = " ".join(value[j : j + 4] for j in range(0, 16, 4))
            gold("银行卡 %s 已完成绑定。" % surface, surface, "BANKCARD")
        else:
            gold("退款卡号%s已受理。" % value, value, "BANKCARD")

    # --- EMAIL 30 ---
    for i in range(30):
        value = "syn.customer%03d@example.com" % (i + 1)
        gold("联系邮箱%s已订阅。" % value, value, "EMAIL")

    # --- CRED 20：sk-syn- 12 / AKIA 4 / ghp_ 4 ---
    for i in range(12):
        value = "sk-syn-%016d" % (1 + i * 7919)
        gold("检测到密钥%s需立即轮换。" % value, value, "CRED")
    for i in range(4):
        value = "AKIA" + ("SYNTH%011d" % (1 + i))
        gold("云凭据 %s 已失效。" % value, value, "CRED")
    for i in range(4):
        value = "ghp_" + ("SYNTH%015d" % (1 + i))
        gold("仓库令牌%s已吊销。" % value, value, "CRED")

    # --- NAME 10 ---
    for i in range(10):
        value = SYNTHETIC_NAMES[i % len(SYNTHETIC_NAMES)]
        gold("患者%s已完成随访。" % value, value, "NAME")

    # --- MRN 10：仅 4 个使用 13800 碰撞号段 ---
    for i in range(4):
        value = "13800%06d" % (900000 + i * 7)
        gold("病历号%s已归档。" % value, value, "MRN")
    for i in range(6):
        value = "SYN-MRN-%06d" % (100001 + i)
        gold("住院病历号%s已调阅。" % value, value, "MRN")

    # --- DIAG 10 ---
    for phrase in DIAG_PHRASES:
        gold("诊断：%s。" % phrase, phrase, "DIAG")

    # --- IP 5：文档保留段 ---
    for value in ["192.0.2.11", "192.0.2.12", "198.51.100.21", "198.51.100.22", "203.0.113.31"]:
        gold("来源地址%s已记录。" % value, value, "IP")

    # --- USERNAME 5 ---
    for i in range(5):
        value = "syn-user-%03d" % (i + 1)
        gold("账号%s已创建。" % value, value, "USERNAME")

    # --- SECRET 5（add-keyed-context-rules：PASSWORD 改名 SECRET，syn-pw- 前缀约定不变）---
    for i in range(5):
        value = "syn-pw-%03d" % (i + 1)
        gold("口令%s需要重置。" % value, value, "SECRET")

    # --- VISIT_NO 5 ---
    for i in range(5):
        value = "SYN-VISIT-%06d" % (200001 + i)
        gold("就诊号%s已生成。" % value, value, "VISIT_NO")

    # --- 独立 controls ---
    invalid_idcards = make_idcards(rng, 8)
    for value in invalid_idcards:
        broken = value[:-1] + ("0" if value[-1] != "0" else "1")
        assert broken != value and broken.startswith("990101")
        control("疑似证件号%s校验不通过。" % broken, broken, "IDCARD", "idcard-bad-checksum")

    invalid_cards = make_bankcards(rng, 8)
    for value in invalid_cards:
        broken = luhn_break(value)
        assert not luhn_ok(broken) and broken.startswith("9999")
        control("疑似卡号%s校验不通过。" % broken, broken, "BANKCARD", "bankcard-bad-luhn")

    for i in range(5):
        value = "ORD%011d" % (20240301001 + i)
        control("订单号%s已完成支付。" % value, value, "ORDER_ID", "order-id")

    for i in range(5):
        value = "%010d" % (1717000000 + i * 97)
        control("时间戳%s已写入日志。" % value, value, "TIMESTAMP", "timestamp")

    for i in range(5):
        value = 20240101000000 + i * 13
        while luhn_ok(str(value)):
            value += 1
        text_value = str(value)
        control("流水号%s已记账。" % text_value, text_value, "LONG_NUMBER", "long-number")

    return gold_cases, control_cases


# ---------------------------------------------------------------- 输出


def distribution(cases: list[dict], key: str) -> dict:
    counts: dict[str, int] = {}
    for case in cases:
        for item in case[key]:
            counts[item["type"]] = counts.get(item["type"], 0) + 1
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=os.path.dirname(os.path.abspath(__file__)),
        help="输出目录（默认脚本所在目录）",
    )
    args = parser.parse_args()

    gold_cases, control_cases = build()
    gold_total = sum(len(c["gold"]) for c in gold_cases)
    control_total = sum(len(c["controls"]) for c in control_cases)

    assert gold_total == 200, gold_total
    assert len(gold_cases) == 200, len(gold_cases)

    lines = [
        json.dumps(case, ensure_ascii=False, sort_keys=True)
        for case in gold_cases + control_cases
    ]
    with open(os.path.join(args.out, "smoke.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    created_with = {
        "detector_revision": DETECTOR_REVISION,
        "rules_checksum": RULES_CHECKSUM,
        "normalization_version": NORMALIZATION_VERSION,
    }

    dataset = {
        "version": VERSION,
        "data_kind": "public_synthetic",
        "eval_schema_version": EVAL_SCHEMA_VERSION,
        "unit": "entity",
        "offset_unit": "byte",
        "generator": "tools/eval/gen_smoke.py",
        "generator_version": GENERATOR_VERSION,
        "annotation_guide_version": ANNOTATION_GUIDE_VERSION,
        "seed": SEED,
        "generated_at": GENERATED_AT,
        "created_with": created_with,
        "review_status": "pending",
        "review_record": "tools/eval/review.json",
        "tuning_isolation": "规则先于本集存在，未用于调参；本集只做回归冒烟",
        "gold_total": gold_total,
        "controls_total": control_total,
        "gold_distribution": distribution(gold_cases, "gold"),
        "control_distribution": distribution(control_cases, "controls"),
        "case_count": len(gold_cases) + len(control_cases),
    }
    with open(os.path.join(args.out, "dataset.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(dataset, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")

    review = {
        "dataset_version": VERSION,
        "scope": "all-texts-gold-controls-templates",
        "result": "pending",
        "reviewed_by": None,
        "reviewed_at": None,
        "eval_schema_version": EVAL_SCHEMA_VERSION,
        "generator_version": GENERATOR_VERSION,
        "annotation_guide_version": ANNOTATION_GUIDE_VERSION,
        "created_with": created_with,
        "notes": "草案：待复核人检查全部文本、gold、controls 与生成模板后填写结果、日期与结论。",
    }
    with open(os.path.join(args.out, "review.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(review, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")

    print("gold=%d controls=%d cases=%d" % (gold_total, control_total, len(lines)))


if __name__ == "__main__":
    main()
