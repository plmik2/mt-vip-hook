package com.dsh.mtvip;

import java.lang.reflect.Method;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * MT管理器（bin.mt.plus）VIP 解锁模块 v3 —— 保守版
 *
 * v2 把 l.֡ۨۖ（jadx 的 l.C0324）里全部无参 static native 按返回类型乱挂
 * （7 个 boolean -> true、3 个 long -> 2100），启动时 Main 的 UI 初始化崩了：
 *   Resources$NotFoundException: String resource ID #0xfffff
 *   at bin.mt.plus.Main.^(Main.java:295) → onActivityPostStarted
 * 说明其中某个 boolean/long 被启动流程当条件或索引用了，不能乱开。
 *
 * v3 只挂一个：ۤ()Z（jadx m1690）—— 已确认是 VIP 功能门禁
 * （l.C5885.m14319 里 FTP/SMB/SFTP/WebDav 全看它），其余全部不碰。
 */
public class Hook implements IXposedHookLoadPackage {

    private static final String TAG = "[MTVipHook] ";
    private static final String PKG = "bin.mt.plus";
    /** l.֡ۨۖ —— jadx 的 l.C0324 */
    private static final String CLS_VIP = "l.\u05a1\u06e8\u06d6";
    /** ۤ()Z —— jadx 的 m1690：是不是 VIP（唯一挂载点） */
    private static final String M_IS_VIP = "\u06e4";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!PKG.equals(lp.packageName)) return;
        XposedBridge.log(TAG + "===== 载入 " + lp.packageName + " v3(保守) =====");
        try {
            Class<?> c = Class.forName(CLS_VIP, false, lp.classLoader);
            Method m = c.getDeclaredMethod(M_IS_VIP);
            m.setAccessible(true);
            XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
            XposedBridge.log(TAG + "hook isVip(\\u06e4/m1690) -> true");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook isVip 失败: " + t);
        }
        XposedBridge.log(TAG + "===== 挂载流程结束 =====");
    }
}
