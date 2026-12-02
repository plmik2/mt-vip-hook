package com.dsh.mtvip;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * MT管理器（bin.mt.plus）VIP 解锁模块 v2
 *
 * v1 只挂了 m1690(isVip)/m1689(isLogin)。v2 改成按返回类型批量挂：
 * 类 l.֡ۨۖ（jadx 的 l.C0324）里全部「无参 static native」按返回类型统一处置：
 *   Z(boolean) → true      —— isVip / isLogin / 试用 / 各权益门禁，共 7 个
 *   J(long)    → 2100-01-01 —— 会员到期/起止时间戳，共 3 个
 * 不动 String / Map / void 那几个（可能是 license 串、账号、初始化，改了会出问题）。
 *
 * 逆向依据（2.26.2，jadx + baksmali + objdump 实证）：
 *   - 会员判定 = l.֡ۨۖ 的 native 方法，实现在 libmtprotect.so 的 JNI_OnLoad 动态注册；
 *   - libmtprotect / libmt1 / libmt2 均无反 xposed / 反 frida / TracerPid 检测；
 *   - dex 里无 de.robv / XposedBridge 的 Java 引用，MT 自身不主动检测 Xposed。
 *   - 直接改包会触发 MT_Protector 的 APK 完整性校验（一启动 UnsatisfiedLinkError），
 *     所以走 LSPosed hook，不动原包。
 */
public class Hook implements IXposedHookLoadPackage {

    private static final String TAG = "[MTVipHook] ";
    private static final String PKG = "bin.mt.plus";
    private static final String CLS_VIP = "l.\u05a1\u06e8\u06d6";
    private static final long FAR_FUTURE = 4102444800000L; // 2100-01-01

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!PKG.equals(lp.packageName)) return;
        XposedBridge.log(TAG + "===== 载入 " + lp.packageName + " v2 =====");

        Class<?> c;
        try {
            c = Class.forName(CLS_VIP, false, lp.classLoader);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "找不到 " + CLS_VIP + ": " + t);
            return;
        }

        int nTrue = 0, nLong = 0, nOther = 0;
        for (Method m : c.getDeclaredMethods()) {
            try {
                int mod = m.getModifiers();
                if (!Modifier.isNative(mod) || !Modifier.isStatic(mod)) continue;
                if (m.getParameterTypes().length != 0) { nOther++; continue; }
                Class<?> rt = m.getReturnType();
                m.setAccessible(true);
                if (rt == boolean.class) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                    nTrue++;
                    XposedBridge.log(TAG + "hook " + esc(m.getName()) + "()Z -> true");
                } else if (rt == long.class) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(FAR_FUTURE));
                    nLong++;
                    XposedBridge.log(TAG + "hook " + esc(m.getName()) + "()J -> " + FAR_FUTURE);
                } else {
                    nOther++;
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + "hook " + esc(m.getName()) + " 失败: " + t);
            }
        }
        XposedBridge.log(TAG + "完成: boolean=" + nTrue + ", long=" + nLong + ", 跳过=" + nOther);
        XposedBridge.log(TAG + "===== 挂载流程结束 =====");
    }

    private static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char ch : s.toCharArray()) {
            if (ch < 0x20 || ch > 0x7e) b.append(String.format("\\u%04x", (int) ch));
            else b.append(ch);
        }
        return b.toString();
    }
}
