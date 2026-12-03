package cn.crossdesk.mobile.fnconnect;

import android.app.AlertDialog;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.ArrayAdapter;
import android.widget.TextView;

/**
 * Native Android dialog for binding a Feiniu fnOS NAS and choosing the connection strategy
 * (Section 9.1 & 9.2), keeping low-level Cookie/Token/ICE details hidden in the diagnostic view.
 */
public final class FnConnectBindingDialog {
    private static final String[] STRATEGY_LABELS = {
            "自动选择（局域网 → 公网 → P2P → FN Connect → TURN）",
            "仅直连（禁用所有中继）",
            "FN Connect 中继",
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

        CheckBox enableBox = new CheckBox(context);
        enableBox.setText("启用飞牛 FN Connect 适配");
        enableBox.setChecked(cfg.enabled);
        box.addView(enableBox);

        EditText fnIdInput = new EditText(context);
        fnIdInput.setHint("FN ID（例如 mynas）");
        fnIdInput.setText(cfg.fnId);
        box.addView(fnIdInput);

        EditText lanInput = new EditText(context);
        lanInput.setHint("NAS 局域网地址（可选，例如 http://192.168.31.50:9099）");
        lanInput.setText(cfg.lanAddress);
        box.addView(lanInput);

        EditText pubInput = new EditText(context);
        pubInput.setHint("NAS 公网地址或域名（可选）");
        pubInput.setText(cfg.publicAddress);
        box.addView(pubInput);

        TextView stratLabel = new TextView(context);
        stratLabel.setText("连接策略：");
        box.addView(stratLabel);

        Spinner strategySpinner = new Spinner(context);
        strategySpinner.setAdapter(new ArrayAdapter<>(context, android.R.layout.simple_spinner_dropdown_item, STRATEGY_LABELS));
        strategySpinner.setSelection(cfg.strategy.ordinal());
        box.addView(strategySpinner);

        CheckBox preferLanBox = new CheckBox(context);
        preferLanBox.setText("局域网环境优先直连 NAS（免中继流量）");
        preferLanBox.setChecked(cfg.preferLan);
        box.addView(preferLanBox);

        CheckBox autoLoginBox = new CheckBox(context);
        autoLoginBox.setText("打开应用时自动恢复飞牛登录态");
        autoLoginBox.setChecked(cfg.autoLogin);
        box.addView(autoLoginBox);

        CheckBox autoReconnectBox = new CheckBox(context);
        autoReconnectBox.setText("网络切换后自动重连");
        autoReconnectBox.setChecked(cfg.autoReconnect);
        box.addView(autoReconnectBox);

        TextView diagText = new TextView(context);
        diagText.setText("服务器身份指纹: " + (cfg.serverFingerprint.isEmpty() ? "首次连通后自动锁定" : cfg.serverFingerprint));
        box.addView(diagText);

        ScrollView scroll = new ScrollView(context);
        scroll.addView(box);

        AlertDialog dialog = new AlertDialog.Builder(context)
                .setTitle("飞牛 NAS (FN Connect) 绑定设置")
                .setView(scroll)
                .setPositiveButton("保存", (d, w) -> {
                    FnConnectConfig next = new FnConnectConfig();
                    next.enabled = enableBox.isChecked();
                    next.fnId = fnIdInput.getText().toString().trim();
                    next.lanAddress = lanInput.getText().toString().trim();
                    next.publicAddress = pubInput.getText().toString().trim();
                    next.serverFingerprint = cfg.serverFingerprint;
                    next.strategy = FnConnectConfig.ConnectionStrategy.values()[strategySpinner.getSelectedItemPosition()];
                    next.preferLan = preferLanBox.isChecked();
                    next.autoLogin = autoLoginBox.isChecked();
                    next.autoReconnect = autoReconnectBox.isChecked();
                    manager.updateConfig(next);
                    if (onUpdated != null) onUpdated.run();
                })
                .setNeutralButton("连通性测试", null)
                .setNegativeButton("解除绑定", (d, w) -> {
                    manager.revokeAndUnbind();
                    if (onUpdated != null) onUpdated.run();
                })
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
            diagText.setText("正在探测 NAS 局域网与 FN Connect 连通性...");
            Handler main = new Handler(Looper.getMainLooper());
            manager.verifyBeforeConnect((code, detail) -> main.post(() ->
                    diagText.setText("诊断结果 [" + code.name() + "]: " + code.zhMessage + " (" + detail + ")")));
        }));
        dialog.show();
    }
}
