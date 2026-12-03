package cn.crossdesk.mobile.fnconnect;

import android.app.AlertDialog;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.widget.ArrayAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

/**
 * Native Android dialog for logging into a Feiniu fnOS NAS via FN Connect and using it as
 * a complete private CrossDesk server from any network (4G/5G/Wi-Fi).
 * Plaintext password is used only for the one-time encrypted login handshake and is never persisted.
 */
public final class FnConnectBindingDialog {
    private static final String[] STRATEGY_LABELS = {
            "自动选择（P2P 直连优先，失败自动走 NAS 飞牛中继）",
            "仅直连（禁用中继）",
            "飞牛 FN Connect 中继优先",
            "原生 TURN 中继",
            "原版 CrossDesk 模式（完全关闭飞牛能力）"
    };

    private FnConnectBindingDialog() { }

    public static void show(Context context, FnSessionManager manager, Runnable onUpdated) {
        FnConnectConfig cfg = manager.getConfig();
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * context.getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);

        TextView intro = new TextView(context);
        intro.setText("登录飞牛远程（FN Connect）后，任意网络下的电脑与手机均可将 NAS 作为完整私有 CrossDesk 服务器互联（P2P 直连 0 流量，失败自动走 NAS 飞牛中继）。");
        box.addView(intro);

        CheckBox enableBox = new CheckBox(context);
        enableBox.setText("启用飞牛 NAS (FN Connect) 私有服务器");
        enableBox.setChecked(cfg.enabled || !manager.hasSession());
        box.addView(enableBox);

        EditText fnIdInput = new EditText(context);
        fnIdInput.setHint("FN ID（例如 mynas）");
        fnIdInput.setText(cfg.fnId);
        box.addView(fnIdInput);

        EditText userInput = new EditText(context);
        userInput.setHint("NAS 本地账号用户名");
        userInput.setText(manager.getUsername());
        box.addView(userInput);

        EditText passInput = new EditText(context);
        passInput.setHint(manager.hasSession() ? "NAS 密码（已登录，留空则仅保存配置）" : "NAS 登录密码（绝不明文保存）");
        passInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(passInput);

        EditText accessCodeInput = new EditText(context);
        accessCodeInput.setHint("飞牛远程访问码（未开启可留空）");
        box.addView(accessCodeInput);

        EditText totpInput = new EditText(context);
        totpInput.setHint("二次验证 6 位动态码（未开启可留空）");
        totpInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        box.addView(totpInput);

        TextView stratLabel = new TextView(context);
        stratLabel.setText("连接策略：");
        box.addView(stratLabel);

        Spinner strategySpinner = new Spinner(context);
        strategySpinner.setAdapter(new ArrayAdapter<>(context, android.R.layout.simple_spinner_dropdown_item, STRATEGY_LABELS));
        strategySpinner.setSelection(cfg.strategy.ordinal());
        box.addView(strategySpinner);

        CheckBox autoLoginBox = new CheckBox(context);
        autoLoginBox.setText("Token 过期/切网时自动免密续期（longToken）");
        autoLoginBox.setChecked(cfg.autoLogin);
        box.addView(autoLoginBox);

        CheckBox autoReconnectBox = new CheckBox(context);
        autoReconnectBox.setText("网络切换后自动校验并重连");
        autoReconnectBox.setChecked(cfg.autoReconnect);
        box.addView(autoReconnectBox);

        TextView diagText = new TextView(context);
        String loginState = manager.hasSession()
                ? ("已登录：" + manager.getUsername() + "@" + FnAuthClient.fnHost(cfg.fnId))
                : "当前未登录飞牛远程";
        diagText.setText(loginState + "\n服务器指纹："
                + (cfg.serverFingerprint.isEmpty() ? "首次连通后自动锁定" : cfg.serverFingerprint));
        box.addView(diagText);

        ScrollView scroll = new ScrollView(context);
        scroll.addView(box);

        AlertDialog dialog = new AlertDialog.Builder(context)
                .setTitle("飞牛 NAS (FN Connect) 登录与绑定")
                .setView(scroll)
                .setPositiveButton("登录并保存", null)
                .setNeutralButton("连通性测试", null)
                .setNegativeButton("退出并恢复原版", (d, w) -> {
                    manager.revokeAndUnbind();
                    if (onUpdated != null) onUpdated.run();
                })
                .create();

        Handler main = new Handler(Looper.getMainLooper());
        dialog.setOnShowListener(d -> {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                FnConnectConfig next = new FnConnectConfig();
                next.enabled = enableBox.isChecked();
                next.fnId = fnIdInput.getText().toString().trim();
                next.serverFingerprint = cfg.serverFingerprint;
                next.strategy = FnConnectConfig.ConnectionStrategy.values()[strategySpinner.getSelectedItemPosition()];
                next.autoLogin = autoLoginBox.isChecked();
                next.autoReconnect = autoReconnectBox.isChecked();
                next.preferLan = true;

                String user = userInput.getText().toString().trim();
                String pwd = passInput.getText().toString();
                String accessCode = accessCodeInput.getText().toString().trim();
                String totp = totpInput.getText().toString().trim();

                if (!next.enabled || next.strategy == FnConnectConfig.ConnectionStrategy.UPSTREAM_ORIGINAL) {
                    manager.updateConfig(next);
                    dialog.dismiss();
                    if (onUpdated != null) onUpdated.run();
                    return;
                }
                if (next.fnId.isEmpty()) {
                    diagText.setText("请先填写飞牛 FN ID（例如 mynas）");
                    return;
                }
                if (pwd.isEmpty() && manager.hasSession()) {
                    manager.updateConfig(next);
                    dialog.dismiss();
                    if (onUpdated != null) onUpdated.run();
                    return;
                }
                if (user.isEmpty() || pwd.isEmpty()) {
                    diagText.setText("首次连接请输入 NAS 本地账号用户名与密码");
                    return;
                }
                diagText.setText("正在通过 FN Connect 登录 " + FnAuthClient.fnHost(next.fnId) + " ...");
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);
                manager.loginAndBind(next, user, pwd, accessCode, totp, (code, detail) -> main.post(() -> {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                    if (code == FnConnectConfig.DiagnosticCode.OK) {
                        passInput.setText("");
                        dialog.dismiss();
                        if (onUpdated != null) onUpdated.run();
                    } else {
                        diagText.setText("[" + code.name() + "] " + detail);
                    }
                }));
            });

            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                diagText.setText("正在通过 FN Connect 检测 NAS CrossDesk 服务端...");
                manager.verifyBeforeConnect((code, detail) -> main.post(() ->
                        diagText.setText("诊断结果 [" + code.name() + "]：" + code.zhMessage + " (" + detail + ")")));
            });
        });
        dialog.show();
    }
}
