/* sc_shield.h —— vault 段装载接口 */
#ifndef SC_SHIELD_H
#define SC_SHIELD_H

/* 解密 vault 并返回可执行映射基址；失败返回 NULL（调用方必须回退） */
void *sc_shield_load(void);

/* 释放 vault 映射 */
void sc_shield_unload(void);

#endif /* SC_SHIELD_H */
