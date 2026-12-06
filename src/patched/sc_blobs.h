/* 自动生成：sc_gen.py —— 加密字符串访问层 */
#ifndef SC_BLOBS_H
#define SC_BLOBS_H

#include <stddef.h>
#include "sc_core.h"
#include "sc_blobs_raw.h"

#define SC_SLOTS 32
#define SC_SLOT_CAP 256

/* 同一语句内多个字面量各自取一个栈槽，避免互相覆盖 */
static inline const char *sc_str_slot(const sc_str_blob *b)
{
    static char pool[SC_SLOTS][SC_SLOT_CAP];
    static int idx;
    char *dst = pool[idx];
    idx = (idx + 1) & (SC_SLOTS - 1);
    if (!sc_str_open(b, dst, SC_SLOT_CAP))
        return "";
    return dst;
}

#define SCXXXsc_s_0049_00(s) sc_str_slot(&sc_blob_Xsc_s_0049_00)
#define SCXXXsc_s_0104_00(s) sc_str_slot(&sc_blob_Xsc_s_0104_00)
#define SCXXXsc_s_0118_00(s) sc_str_slot(&sc_blob_Xsc_s_0118_00)
#define SCXXXsc_s_0138_00(s) sc_str_slot(&sc_blob_Xsc_s_0138_00)
#define SCXXXsc_s_0139_00(s) sc_str_slot(&sc_blob_Xsc_s_0139_00)
#define SCXXXsc_s_0148_00(s) sc_str_slot(&sc_blob_Xsc_s_0148_00)
#define SCXXXsc_s_0169_00(s) sc_str_slot(&sc_blob_Xsc_s_0169_00)
#define SCXXXsc_s_0173_00(s) sc_str_slot(&sc_blob_Xsc_s_0173_00)
#define SCXXXsc_s_0176_00(s) sc_str_slot(&sc_blob_Xsc_s_0176_00)
#define SCXXXsc_s_0179_00(s) sc_str_slot(&sc_blob_Xsc_s_0179_00)
#define SCXXXsc_s_0226_00(s) sc_str_slot(&sc_blob_Xsc_s_0226_00)
#define SCXXXsc_s_0227_00(s) sc_str_slot(&sc_blob_Xsc_s_0227_00)
#define SCXXXsc_s_0237_00(s) sc_str_slot(&sc_blob_Xsc_s_0237_00)
#define SCXXXsc_s_0249_00(s) sc_str_slot(&sc_blob_Xsc_s_0249_00)
#define SCXXXsc_s_0268_00(s) sc_str_slot(&sc_blob_Xsc_s_0268_00)
#define SCXXXsc_s_0273_00(s) sc_str_slot(&sc_blob_Xsc_s_0273_00)
#define SCXXXsc_s_0277_00(s) sc_str_slot(&sc_blob_Xsc_s_0277_00)
#define SCXXXsc_s_0319_00(s) sc_str_slot(&sc_blob_Xsc_s_0319_00)
#define SCXXXsc_s_0489_00(s) sc_str_slot(&sc_blob_Xsc_s_0489_00)
#define SCXXXsc_s_0510_00(s) sc_str_slot(&sc_blob_Xsc_s_0510_00)
#define SCXXXsc_s_0519_00(s) sc_str_slot(&sc_blob_Xsc_s_0519_00)
#define SCXXXsc_s_0526_00(s) sc_str_slot(&sc_blob_Xsc_s_0526_00)
#define SCXXXsc_s_0532_00(s) sc_str_slot(&sc_blob_Xsc_s_0532_00)
#define SCXXXsc_s_0537_00(s) sc_str_slot(&sc_blob_Xsc_s_0537_00)
#define SCXXXsc_s_0544_00(s) sc_str_slot(&sc_blob_Xsc_s_0544_00)
#define SCXXXsc_s_0552_00(s) sc_str_slot(&sc_blob_Xsc_s_0552_00)
#define SCXXXsc_s_0561_00(s) sc_str_slot(&sc_blob_Xsc_s_0561_00)
#define SCXXXsc_s_0577_00(s) sc_str_slot(&sc_blob_Xsc_s_0577_00)
#define SCXXXsc_s_0580_00(s) sc_str_slot(&sc_blob_Xsc_s_0580_00)
#define SCXXXsc_s_0583_00(s) sc_str_slot(&sc_blob_Xsc_s_0583_00)
#define SCXXXsc_s_0590_00(s) sc_str_slot(&sc_blob_Xsc_s_0590_00)
#define SCXXXsc_s_0594_00(s) sc_str_slot(&sc_blob_Xsc_s_0594_00)
#define SCXXXsc_s_0601_00(s) sc_str_slot(&sc_blob_Xsc_s_0601_00)
#define SCXXXsc_s_0605_00(s) sc_str_slot(&sc_blob_Xsc_s_0605_00)
#define SCXXXsc_s_0609_00(s) sc_str_slot(&sc_blob_Xsc_s_0609_00)
#define SCXXXsc_s_0614_00(s) sc_str_slot(&sc_blob_Xsc_s_0614_00)
#define SCXXXsc_s_0622_00(s) sc_str_slot(&sc_blob_Xsc_s_0622_00)
#define SCXXXsc_s_0630_00(s) sc_str_slot(&sc_blob_Xsc_s_0630_00)

#endif /* SC_BLOBS_H */
