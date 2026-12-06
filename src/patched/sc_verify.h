/* sc_verify.h —— 运行期完整性自校验 */
#ifndef SC_VERIFY_H
#define SC_VERIFY_H

/* 校验 vault 载荷、关键常量与自身代码段摘要。
 * 返回 0 表示一致；非 0 表示被篡改（位图，各位含义见实现）。 */
unsigned sc_verify_integrity(void);

/* 是否允许继续执行：0 = 放行，非 0 = 应静默降级 */
int sc_verify_gate(void);

#endif /* SC_VERIFY_H */
