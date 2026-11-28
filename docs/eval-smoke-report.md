[!] 合成集不得作为业务能力结论

# 评测报告

数据集 ds-v0.1.0（public_synthetic / entity / byte）· 用例 231 · 金标 200
运行器 1 · 检测器修订 1 · 规则校验和 4734364531920050241 · 归一化版本 1
数据创建于检测器修订 1 · 规则校验和 4734364531920050241 · 归一化版本 1

## 受支持类型

| 类型 | 金标 | TP | FP | FN | P | R | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PHONE | 40 | 40 | 4 | 0 | 0.9091 | 1.0000 | 0.9524 |
| IDCARD | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| BANKCARD | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| EMAIL | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| CRED | 20 | 20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

## 受支持合计（micro）

TP 150 · FP 4 · FN 0 · P 0.9740 · R 1.0000 · F1 0.9868

## 全类型检测覆盖率

150 / 200 = 0.7500

## 未支持类型

NAME / MRN / DIAG / IP / USERNAME / PASSWORD / VISIT_NO

## 错误分类（不含原文）

| 用例 | 类型 | 分类 | 金标类型 |
| --- | --- | --- | --- |
| g151 | NAME | miss | - |
| g152 | NAME | miss | - |
| g153 | NAME | miss | - |
| g154 | NAME | miss | - |
| g155 | NAME | miss | - |
| g156 | NAME | miss | - |
| g157 | NAME | miss | - |
| g158 | NAME | miss | - |
| g159 | NAME | miss | - |
| g160 | NAME | miss | - |
| g161 | MRN | type-mismatch | - |
| g161 | PHONE | fp-unsupported-overlap | MRN |
| g162 | MRN | type-mismatch | - |
| g162 | PHONE | fp-unsupported-overlap | MRN |
| g163 | MRN | type-mismatch | - |
| g163 | PHONE | fp-unsupported-overlap | MRN |
| g164 | MRN | type-mismatch | - |
| g164 | PHONE | fp-unsupported-overlap | MRN |
| g165 | MRN | miss | - |
| g166 | MRN | miss | - |
| g167 | MRN | miss | - |
| g168 | MRN | miss | - |
| g169 | MRN | miss | - |
| g170 | MRN | miss | - |
| g171 | DIAG | miss | - |
| g172 | DIAG | miss | - |
| g173 | DIAG | miss | - |
| g174 | DIAG | miss | - |
| g175 | DIAG | miss | - |
| g176 | DIAG | miss | - |
| g177 | DIAG | miss | - |
| g178 | DIAG | miss | - |
| g179 | DIAG | miss | - |
| g180 | DIAG | miss | - |
| g181 | IP | miss | - |
| g182 | IP | miss | - |
| g183 | IP | miss | - |
| g184 | IP | miss | - |
| g185 | IP | miss | - |
| g186 | USERNAME | miss | - |
| g187 | USERNAME | miss | - |
| g188 | USERNAME | miss | - |
| g189 | USERNAME | miss | - |
| g190 | USERNAME | miss | - |
| g191 | PASSWORD | miss | - |
| g192 | PASSWORD | miss | - |
| g193 | PASSWORD | miss | - |
| g194 | PASSWORD | miss | - |
| g195 | PASSWORD | miss | - |
| g196 | VISIT_NO | miss | - |
| g197 | VISIT_NO | miss | - |
| g198 | VISIT_NO | miss | - |
| g199 | VISIT_NO | miss | - |
| g200 | VISIT_NO | miss | - |

## 底线

min-precision 0.9000 · min-recall 0.9000
结果：通过
