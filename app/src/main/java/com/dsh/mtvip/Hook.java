package com.dsh.mtvip;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * MT管理器（bin.mt.plus）VIP 解锁模块 v1
 *
 * 逆向结论（2.26.2，jadx + baksmali 实证）：
 *   全局会员判定 = 类 l.֡ۨۖ（jadx 里叫 l.C0324）里的 native 方法
 *     ۤ()Z  ← 原 m1690，30 处调用，VIP 功能门禁（FTP/SMB/SFTP/WebDav 等）
 *     ۢ()Z  ← 原 m1689，22 处调用，已登录/已激活态
 *   两者都是 native，实现在 libmtprotect.so 的 JNI_OnLoad 里动态注册。
 *   直接改包会触发 MT_Protector 的 APK 完整性校验，一启动就崩，
 *   所以不改包，用 LSPosed hook 这两个方法恒返回 true。
 */
public class Hook implements IXposedHookLoadPackage {

    private static final String TAG = "[MTVipHook] ";
    private static final String PKG = "bin.mt.plus";

    /** l.֡ۨۖ —— jadx 的 l.C0324 */
    private static final String CLS_VIP = "l.\u05a1\u06e8\u06d6";
    /** ۤ()Z —— jadx 的 m1690：是不是 VIP */
    private static final String M_IS_VIP = "\u06e4";
    /** ۢ()Z —— jadx 的 m1689：已登录/已激活 */
    private static final String M_IS_LOGIN = "\u06e2";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!PKG.equals(lp.packageName)) return;
        XposedBridge.log(TAG + "===== 载入 " + lp.packageName + " =====");

        hookBool(lp, M_IS_VIP, "isVip(ۤ/m1690)");
        hookBool(lp, M_IS_LOGIN, "isLogin(ۢ/m1689)");

        dumpNatives(lp);
        XposedBridge.log(TAG + "===== 挂载流程结束 =====");
    }

    private void hookBool(XC_LoadPackage.LoadPackageParam lp, String name, String tag) {
        try {
            Class<?> c = Class.forName(CLS_VIP, false, lp.classLoader);
            Method m = c.getDeclaredMethod(name);
            m.setAccessible(true);
            XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
            XposedBridge.log(TAG + "hook " + tag + " -> true");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook " + tag + " 失败: " + t);
        }
    }

    /** 把该类的全部 native 方法名打进日志，方便下一版对照修正 */
    private void dumpNatives(XC_LoadPackage.LoadPackageParam lp) {
        try {
            Class<?> c = Class.forName(CLS_VIP, false, lp.classLoader);
            StringBuilder sb = new StringBuilder();
            for (Method m : c.getDeclaredMethods()) {
                if (Modifier.isNative(m.getModifiers())) {
                    sb.append(esc(m.getName())).append('(');
                    Class<?>[] ps = m.getParameterTypes();
                    for (int i = 0; i < ps.length; i++) {
                        if (i > 0) sb.append(',');
                        sb.append(ps[i].getSimpleName());
                    }
                    sb.append("):").append(m.getReturnType().getSimpleName()).append("  ");
                }
            }
            XposedBridge.log(TAG + "native 方法清单: " + sb);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "dumpNatives 失败: " + t);
        }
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
