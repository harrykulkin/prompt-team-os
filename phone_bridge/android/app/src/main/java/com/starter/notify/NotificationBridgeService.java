package com.starter.notify;

import android.app.Notification;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import org.json.JSONObject;

import java.util.Map;

/**
 * Generic Android NotificationListenerService template.
 * Configure ALLOWED_PACKAGES / channel mappings via BuildConfig or resources.
 */
public class NotificationBridgeService extends NotificationListenerService {
    private static final int SKIP_FLAGS = Notification.FLAG_ONGOING_EVENT
            | Notification.FLAG_FOREGROUND_SERVICE
            | Notification.FLAG_GROUP_SUMMARY;

    private final PackageFilter.DedupWindow dedup = new PackageFilter.DedupWindow();

    protected Map<String, String> packageChannels() {
        return Map.of(
                "com.example.threads", "threads",
                "com.example.social", "social"
        );
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        if (sbn == null) {
            return;
        }
        String pkg = sbn.getPackageName();
        String channel = packageChannels().get(pkg);
        if (channel == null) {
            return;
        }
        Notification n = sbn.getNotification();
        if (n == null || (n.flags & SKIP_FLAGS) != 0) {
            return;
        }
        Bundle ex = n.extras;
        String title = readExtra(ex, Notification.EXTRA_TITLE);
        String text = readExtra(ex, Notification.EXTRA_TEXT);
        if (title.isEmpty() && text.isEmpty()) {
            return;
        }
        if (PackageFilter.isSensitiveCodeNotice(title + "\n" + text)) {
            return;
        }
        String key = channel + "\n" + pkg + "\n" + title + "\n" + text;
        if (dedup.seenRecently(key, System.currentTimeMillis())) {
            return;
        }
        try {
            JSONObject rec = new JSONObject();
            rec.put("type", channel);
            rec.put("pkg", pkg);
            rec.put("post_time", sbn.getPostTime());
            rec.put("title", title);
            rec.put("text", text);
            enqueuePayload(rec.toString());
        } catch (Exception e) {
            dedup.forget(key);
        }
    }

    protected void enqueuePayload(String jsonPayload) {
        // Override with HTTPS POST worker carrying X-Bridge-Key header to your Lambda endpoint.
    }

    private static String readExtra(Bundle ex, String key) {
        if (ex == null) {
            return "";
        }
        CharSequence cs = ex.getCharSequence(key);
        return cs == null ? "" : cs.toString().trim();
    }
}
