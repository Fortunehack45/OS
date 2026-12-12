package ng.boo.app;

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import androidx.activity.OnBackPressedCallback;
import androidx.core.app.ActivityCompat;
import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;
import com.getcapacitor.BridgeActivity;
import java.util.ArrayList;
import java.util.List;

public class MainActivity extends BridgeActivity {
  private static final String NOTIF_CHANNEL_ID = "boo_alerts_v1";
  private int lastTopPx = 0;
  private int lastBottomPx = 0;

  private void createNotificationChannel() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      NotificationChannel channel = new NotificationChannel(
        NOTIF_CHANNEL_ID,
        "Boo Notifications",
        NotificationManager.IMPORTANCE_HIGH
      );
      channel.setDescription("Messages, likes, comments, replies, and new subscribers");
      channel.enableVibration(true);
      channel.enableLights(true);
      channel.setLightColor(Color.parseColor("#10B981"));
      NotificationManager manager = getSystemService(NotificationManager.class);
      if (manager != null) {
        manager.createNotificationChannel(channel);
      }
    }
  }

  private void handleDeepLinkIntent(Intent intent) {
    if (intent == null) return;

    // 1. Handle tap from a Boo heads-up notification
    String notifRoute = intent.getStringExtra("boo_route");
    if (notifRoute != null && !notifRoute.isEmpty() && getBridge() != null && getBridge().getWebView() != null) {
      final String safeRoute = notifRoute.replaceAll("[^a-zA-Z0-9_:\\-.]", "");
      if (!safeRoute.isEmpty()) {
        intent.removeExtra("boo_route");
        getBridge().getWebView().postDelayed(() ->
          getBridge().getWebView().evaluateJavascript(
            "(function(){ if(window.__booOpenNotificationRoute){ window.__booOpenNotificationRoute('" + safeRoute + "'); } })()",
            null
          ),
          350
        );
      }
      return;
    }

    // 2. Handle boo://p/:postId share deep link
    Uri data = intent.getData();
    if (data == null) return;
    String postId = null;
    if ("boo".equals(data.getScheme()) && "p".equals(data.getHost())) {
      String path = data.getPath();
      if (path != null && path.length() > 1) {
        postId = path.substring(1).split("/")[0];
      }
    } else if ("https".equals(data.getScheme())) {
      String path = data.getPath();
      if (path != null && path.startsWith("/p/") && path.length() > 3) {
        postId = path.substring(3).split("/")[0];
      }
    }
    if (postId != null && !postId.isEmpty() && getBridge() != null && getBridge().getWebView() != null) {
      final String safeId = postId.replaceAll("[^a-zA-Z0-9_-]", "");
      if (!safeId.isEmpty()) {
        getBridge().getWebView().postDelayed(() ->
          getBridge().getWebView().evaluateJavascript(
            "(function(){ if(window.__booOpenPost){ window.__booOpenPost('" + safeId + "'); } else { window.location.search = '?post=" + safeId + "'; } })()",
            null
          ),
          350
        );
      }
    }
  }

  @Override
  protected void onNewIntent(Intent intent) {
    super.onNewIntent(intent);
    setIntent(intent);
    handleDeepLinkIntent(intent);
  }

  @Override
  public void onResume() {
    super.onResume();
    if (getBridge() != null && getBridge().getWebView() != null) {
      final WebView webView = getBridge().getWebView();
      final String url = webView.getUrl();
      if (url == null || url.isEmpty() || "about:blank".equals(url)) {
        webView.loadUrl(getBridge().getLocalUrl());
      } else {
        webView.postDelayed(() ->
          webView.evaluateJavascript(
            "(function(){ var r = document.getElementById('root'); return r ? r.childElementCount : 0; })()",
            val -> {
              if (val == null || "0".equals(val.trim()) || "null".equals(val.trim())) {
                webView.reload();
              }
            }
          ),
          400
        );
      }
    }
  }

  private void applySystemBarTheme(boolean isLight) {
    WindowInsetsControllerCompat controller = WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
    if (controller != null) {
      controller.setAppearanceLightStatusBars(isLight);
      controller.setAppearanceLightNavigationBars(isLight);
    }
  }

  public class ThemeBridge {
    @JavascriptInterface
    public void setTheme(String theme) {
      final boolean isLight = !"dark".equals(theme);
      runOnUiThread(() -> applySystemBarTheme(isLight));
    }

    @JavascriptInterface
    public int getSafeTop() {
      return lastTopPx;
    }

    @JavascriptInterface
    public int getSafeBottom() {
      return lastBottomPx;
    }

    @JavascriptInterface
    public String getAppVersion() {
      try {
        android.content.pm.PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
        long code = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
          ? info.getLongVersionCode()
          : info.versionCode;
        return "v" + info.versionName + " (Build " + code + ")";
      } catch (Exception e) {
        return "";
      }
    }
  }

  public class NotifyBridge {
    @JavascriptInterface
    public void showNotification(String id, String type, String title, String body, String route) {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        if (ContextCompat.checkSelfPermission(MainActivity.this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) {
          return;
        }
      }

      runOnUiThread(() -> {
        Intent tapIntent = new Intent(MainActivity.this, MainActivity.class);
        tapIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        if (route != null && !route.isEmpty()) {
          tapIntent.putExtra("boo_route", route);
        }

        int notifId = id != null ? id.hashCode() : (int) (System.currentTimeMillis() & 0x7fffffff);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
          flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent pendingIntent = PendingIntent.getActivity(MainActivity.this, notifId, tapIntent, flags);

        String category = "MESSAGE".equals(type)
          ? NotificationCompat.CATEGORY_MESSAGE
          : NotificationCompat.CATEGORY_SOCIAL;

        NotificationCompat.Builder builder = new NotificationCompat.Builder(MainActivity.this, NOTIF_CHANNEL_ID)
          .setSmallIcon(R.drawable.ic_stat_boo)
          .setContentTitle(title != null && !title.isEmpty() ? title : "Boo")
          .setContentText(body != null ? body : "")
          .setStyle(new NotificationCompat.BigTextStyle().bigText(body != null ? body : ""))
          .setColor(Color.parseColor("#13B882"))
          .setPriority(NotificationCompat.PRIORITY_HIGH)
          .setCategory(category)
          .setDefaults(NotificationCompat.DEFAULT_ALL)
          .setAutoCancel(true)
          .setContentIntent(pendingIntent);

        BooNotificationActionReceiver.attachActions(MainActivity.this, builder, notifId, id, type, route);

        try {
          NotificationManagerCompat.from(MainActivity.this).notify(notifId, builder.build());
        } catch (SecurityException ignored) {
          // Permission revoked at runtime
        }
      });
    }

    @JavascriptInterface
    public void requestPermission() {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        if (ContextCompat.checkSelfPermission(MainActivity.this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) {
          runOnUiThread(() ->
            ActivityCompat.requestPermissions(
              MainActivity.this,
              new String[] { Manifest.permission.POST_NOTIFICATIONS },
              1002
            )
          );
        }
      }
    }

    @JavascriptInterface
    public void syncSession(String apiBase, String authToken) {
      if (apiBase == null || apiBase.isEmpty() || authToken == null || authToken.isEmpty()) return;
      android.content.SharedPreferences prefs = getSharedPreferences(BooNotificationJobService.PREFS_NAME, MODE_PRIVATE);
      String prevToken = BooSecureStorage.getString(MainActivity.this, BooNotificationJobService.KEY_AUTH_TOKEN);
      BooSecureStorage.putString(MainActivity.this, BooNotificationJobService.KEY_AUTH_TOKEN, authToken);
      android.content.SharedPreferences.Editor editor = prefs.edit()
        .putString(BooNotificationJobService.KEY_API_BASE, apiBase)
        .remove(BooNotificationJobService.KEY_AUTH_TOKEN);
      if (!authToken.equals(prevToken)) {
        editor.remove(BooNotificationJobService.KEY_SEEN_IDS);
        editor.putBoolean(BooNotificationJobService.KEY_NEEDS_SEED, true);
      }
      editor.apply();
      BooNotificationJobService.schedule(MainActivity.this);
      BooNotificationAlarmReceiver.scheduleNext(MainActivity.this, 5_000L);
    }

    @JavascriptInterface
    public void syncNotifyRefreshToken(String refreshToken) {
      if (refreshToken == null || refreshToken.isEmpty()) return;
      BooSecureStorage.putString(MainActivity.this, BooNotificationJobService.KEY_NOTIFY_RT, refreshToken);
      BooNotificationJobService.schedule(MainActivity.this);
      BooNotificationAlarmReceiver.scheduleNext(MainActivity.this, 5_000L);
    }

    @JavascriptInterface
    public void clearSession() {
      BooSecureStorage.remove(MainActivity.this, BooNotificationJobService.KEY_AUTH_TOKEN);
      BooSecureStorage.remove(MainActivity.this, BooNotificationJobService.KEY_NOTIFY_RT);
      getSharedPreferences(BooNotificationJobService.PREFS_NAME, MODE_PRIVATE)
        .edit()
        .remove(BooNotificationJobService.KEY_AUTH_TOKEN)
        .remove(BooNotificationJobService.KEY_SEEN_IDS)
        .putBoolean(BooNotificationJobService.KEY_NEEDS_SEED, true)
        .apply();
      BooNotificationJobService.cancel(MainActivity.this);
      BooNotificationAlarmReceiver.cancel(MainActivity.this);
    }

    @JavascriptInterface
    public void markSeen(String csvIds) {
      if (csvIds == null || csvIds.isEmpty()) return;
      List<String> list = new ArrayList<>();
      for (String id : csvIds.split(",")) {
        if (!id.isEmpty()) list.add(id);
      }
      BooNotificationJobService.markSeenIds(MainActivity.this, list);
    }
  }

  @Override
  public void onCreate(Bundle savedInstanceState) {
    registerPlugin(BooSecureStoragePlugin.class);
    registerPlugin(BooEnginePlugin.class);
    super.onCreate(savedInstanceState);
    boolean isDebuggable = (getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    WebView.setWebContentsDebuggingEnabled(isDebuggable);
    createNotificationChannel();
    BooNotificationAlarmReceiver.scheduleNext(this, 5_000L);

    WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
    getWindow().setStatusBarColor(Color.TRANSPARENT);
    getWindow().setNavigationBarColor(Color.TRANSPARENT);
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      getWindow().setNavigationBarContrastEnforced(false);
    }
    applySystemBarTheme(true);

    if (getBridge() != null && getBridge().getWebView() != null) {
      WebView webView = getBridge().getWebView();
      webView.addJavascriptInterface(new ThemeBridge(), "AndroidTheme");
      webView.addJavascriptInterface(new NotifyBridge(), "AndroidNotify");
      webView.setOverScrollMode(WebView.OVER_SCROLL_NEVER);
      webView.setVerticalScrollBarEnabled(false);
      webView.setHorizontalScrollBarEnabled(false);
      webView.setLongClickable(false);
      webView.setHapticFeedbackEnabled(true);
      WebSettings settings = webView.getSettings();
      settings.setSupportZoom(false);
      settings.setBuiltInZoomControls(false);
      settings.setDisplayZoomControls(false);
      settings.setMediaPlaybackRequiresUserGesture(false);
    }

    handleDeepLinkIntent(getIntent());

    // Intercept Android hardware/gesture Back so it navigates within Boo instead of exiting the app
    getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
      @Override
      public void handleOnBackPressed() {
        if (getBridge() != null && getBridge().getWebView() != null) {
          getBridge().getWebView().evaluateJavascript(
            "(function(){ return window.__booHandleAndroidBack ? window.__booHandleAndroidBack() : 'exit'; })()",
            value -> {
              if (value != null && value.contains("handled")) {
                return;
              }
              runOnUiThread(() -> moveTaskToBack(true));
            }
          );
        } else {
          moveTaskToBack(true);
        }
      }
    });

    ViewCompat.setOnApplyWindowInsetsListener(findViewById(android.R.id.content), (v, windowInsets) -> {
      Insets insets = windowInsets.getInsets(
        WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout()
      );
      float density = getResources().getDisplayMetrics().density;
      int topDp = Math.round(insets.top / density);
      int bottomDp = Math.round(insets.bottom / density);
      if (topDp > 0) {
        lastTopPx = topDp;
      }
      if (bottomDp > 0) {
        lastBottomPx = bottomDp;
      }
      if (getBridge() != null && getBridge().getWebView() != null) {
        final int applyTop = lastTopPx;
        final int applyBottom = lastBottomPx;
        getBridge().getWebView().post(() ->
          getBridge().getWebView().evaluateJavascript(
            "if (" + applyTop + " > 0) document.documentElement.style.setProperty('--safe-top', '" + applyTop + "px');" +
            "if (" + applyBottom + " > 0) document.documentElement.style.setProperty('--safe-bottom', '" + applyBottom + "px');",
            null
          )
        );
      }
      return windowInsets;
    });

    List<String> permsToRequest = new ArrayList<>();
    if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
      permsToRequest.add(Manifest.permission.CAMERA);
    }
    if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
      permsToRequest.add(Manifest.permission.RECORD_AUDIO);
    }
    if (ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
      permsToRequest.add(Manifest.permission.ACCESS_FINE_LOCATION);
      permsToRequest.add(Manifest.permission.ACCESS_COARSE_LOCATION);
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
        permsToRequest.add(Manifest.permission.POST_NOTIFICATIONS);
      }
    }
    if (!permsToRequest.isEmpty()) {
      ActivityCompat.requestPermissions(this, permsToRequest.toArray(new String[0]), 1001);
    }
  }
}
