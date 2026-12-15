package org.avovaglobal.app;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.DownloadListener;
import android.webkit.WebSettings;
import android.view.ViewGroup;
import android.widget.Toast;
import android.graphics.Color;

import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;
import androidx.webkit.WebViewAssetLoader;

public class MainActivity extends Activity {
    private static final int FILE_CHOOSER_REQUEST_CODE = 1001;
    private static final String PREFS = "avova_update";
    private static final String KEY_DOWNLOAD_ID = "download_id";
    private static final String KEY_HANDLED_ID = "handled_download_id";
    private static final String KEY_WAITING_PERMISSION = "waiting_install_permission";
    private WebView webView;
    private WebViewAssetLoader assetLoader;
    private ValueCallback<Uri[]> filePathCallback;
    private boolean receiverRegistered = false;

    private final BroadcastReceiver downloadReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (DownloadManager.ACTION_DOWNLOAD_COMPLETE.equals(intent.getAction())) {
                long id = intent.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1L);
                long expected = getPreferences(MODE_PRIVATE).getLong(KEY_DOWNLOAD_ID, -1L);
                if (id == expected) finishApkDownload(id);
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        getWindow().setStatusBarColor(Color.rgb(4, 26, 51));
        getWindow().setNavigationBarColor(Color.rgb(3, 19, 38));
        WindowInsetsControllerCompat barsController =
            WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        barsController.setAppearanceLightStatusBars(false);
        barsController.setAppearanceLightNavigationBars(false);

        assetLoader = new WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
            .build();
        webView = new WebView(this);
        webView.setLayoutParams(new ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));
        ViewCompat.setOnApplyWindowInsetsListener(webView, (view, windowInsets) -> {
            Insets safeInsets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout()
                    | WindowInsetsCompat.Type.ime()
            );
            view.setPadding(safeInsets.left, safeInsets.top, safeInsets.right, safeInsets.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(true);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public android.webkit.WebResourceResponse shouldInterceptRequest(WebView view, android.webkit.WebResourceRequest request) {
                return assetLoader.shouldInterceptRequest(request.getUrl());
            }
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, android.webkit.WebResourceRequest request) {
                return handleExternalUrl(request.getUrl());
            }
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleExternalUrl(Uri.parse(url));
            }
        });
        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, contentLength) -> {
            Uri uri = Uri.parse(url);
            if (isApkUrl(uri) || "application/vnd.android.package-archive".equals(mimeType)) {
                startApkDownload(uri);
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (filePathCallback != null) filePathCallback.onReceiveValue(null);
                filePathCallback = callback;
                try {
                    startActivityForResult(params.createIntent(), FILE_CHOOSER_REQUEST_CODE);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    callback.onReceiveValue(null);
                    return false;
                }
            }
        });

        setContentView(webView);
        ViewCompat.requestApplyInsets(webView);
        ContextCompat.registerReceiver(this, downloadReceiver,
            new IntentFilter(DownloadManager.ACTION_DOWNLOAD_COMPLETE),
            ContextCompat.RECEIVER_NOT_EXPORTED);
        receiverRegistered = true;

        if (savedInstanceState == null) webView.loadUrl("https://appassets.androidplatform.net/assets/index.html");
        else webView.restoreState(savedInstanceState);
    }

    private boolean handleExternalUrl(Uri uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if ("mailto".equals(scheme)) { openExternalMail(uri); return true; }
        if ("tel".equals(scheme)) {
            openExternalIntent(new Intent(Intent.ACTION_DIAL, uri));
            return true;
        }
        if ("appassets.androidplatform.net".equals(uri.getHost())) return false;
        if (isApkUrl(uri)) { startApkDownload(uri); return true; }
        return false;
    }

    private boolean isApkUrl(Uri uri) {
        String path = uri.getPath() == null ? "" : uri.getPath();
        return path.toLowerCase().endsWith(".apk")
            || path.contains("/releases/latest/download/AVOVAGLOBAL.apk")
            || path.contains("/releases/download/");
    }

    private void startApkDownload(Uri uri) {
        try {
            DownloadManager manager = (DownloadManager) getSystemService(DOWNLOAD_SERVICE);
            if (manager == null) throw new IllegalStateException("Gerenciador de downloads indisponível");

            long previousId = getPreferences(MODE_PRIVATE).getLong(KEY_DOWNLOAD_ID, -1L);
            if (previousId != -1L && isDownloadRunning(manager, previousId)) {
                Toast.makeText(this, "O download do AVOVA GLOBAL já está em andamento. Acompanhe a notificação do celular.", Toast.LENGTH_LONG).show();
                return;
            }

            String fileName = "AVOVAGLOBAL-atualizacao-" + System.currentTimeMillis() + ".apk";
            DownloadManager.Request request = new DownloadManager.Request(uri);
            request.setTitle("AVOVA GLOBAL — atualização");
            request.setDescription("Baixando o APK. O instalador será aberto quando o download terminar.");
            request.setMimeType("application/vnd.android.package-archive");
            request.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            request.setAllowedOverMetered(true);
            request.setAllowedOverRoaming(true);
            request.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);

            long id = manager.enqueue(request);
            getPreferences(MODE_PRIVATE).edit().putLong(KEY_DOWNLOAD_ID, id).remove(KEY_HANDLED_ID).apply();
            Toast.makeText(this, "Download iniciado. O instalador abrirá automaticamente quando terminar.", Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, "Não foi possível iniciar o download. Verifique a conexão e tente novamente.", Toast.LENGTH_LONG).show();
        }
    }

    private boolean isDownloadRunning(DownloadManager manager, long id) {
        DownloadManager.Query query = new DownloadManager.Query().setFilterById(id);
        try (Cursor cursor = manager.query(query)) {
            if (cursor == null || !cursor.moveToFirst()) return false;
            int status = cursor.getInt(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS));
            return status == DownloadManager.STATUS_PENDING
                || status == DownloadManager.STATUS_RUNNING
                || status == DownloadManager.STATUS_PAUSED;
        } catch (Exception e) { return false; }
    }

    private void finishApkDownload(long id) {
        long handled = getPreferences(MODE_PRIVATE).getLong(KEY_HANDLED_ID, -1L);
        if (handled == id) return;

        DownloadManager manager = (DownloadManager) getSystemService(DOWNLOAD_SERVICE);
        if (manager == null) return;
        DownloadManager.Query query = new DownloadManager.Query().setFilterById(id);
        try (Cursor cursor = manager.query(query)) {
            if (cursor == null || !cursor.moveToFirst()) return;
            int status = cursor.getInt(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS));
            if (status == DownloadManager.STATUS_FAILED) {
                int reason = cursor.getInt(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON));
                getPreferences(MODE_PRIVATE).edit().remove(KEY_DOWNLOAD_ID).apply();
                Toast.makeText(this, "Falha no download do APK (código " + reason + "). Tente novamente.", Toast.LENGTH_LONG).show();
                return;
            }
            if (status != DownloadManager.STATUS_SUCCESSFUL) return;
        } catch (Exception e) {
            Toast.makeText(this, "Não foi possível confirmar o download do APK.", Toast.LENGTH_LONG).show();
            return;
        }

        Uri apkUri = manager.getUriForDownloadedFile(id);
        if (apkUri == null) {
            Toast.makeText(this, "Download concluído, mas o arquivo não foi localizado. Abra a notificação de downloads.", Toast.LENGTH_LONG).show();
            return;
        }

        // Android 8+ exige autorização explícita para instalar APKs fora da Play Store.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !getPackageManager().canRequestPackageInstalls()) {
            getPreferences(MODE_PRIVATE).edit().putBoolean(KEY_WAITING_PERMISSION, true).apply();
            try {
                Intent settingsIntent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + getPackageName()));
                startActivity(settingsIntent);
                Toast.makeText(this, "Autorize o AVOVA GLOBAL a instalar aplicativos e volte para concluir.", Toast.LENGTH_LONG).show();
            } catch (Exception e) {
                getPreferences(MODE_PRIVATE).edit().remove(KEY_WAITING_PERMISSION).apply();
                Toast.makeText(this, "Não foi possível abrir a autorização de instalação. Você pode habilitá-la nas configurações do Android.", Toast.LENGTH_LONG).show();
            }
            return;
        }

        Intent installIntent = new Intent(Intent.ACTION_VIEW);
        installIntent.setDataAndType(apkUri, "application/vnd.android.package-archive");
        installIntent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivity(installIntent);
            // Só marca como tratado depois que o Android aceitou abrir o instalador.
            getPreferences(MODE_PRIVATE).edit().putLong(KEY_HANDLED_ID, id).remove(KEY_WAITING_PERMISSION).apply();
        } catch (Exception e) {
            // Mantém o download elegível para nova tentativa ao retornar ao app.
            Toast.makeText(this, "APK baixado, mas o instalador não abriu. Verifique a permissão para instalar apps e tente novamente.", Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onResume() {
        super.onResume();
        long id = getPreferences(MODE_PRIVATE).getLong(KEY_DOWNLOAD_ID, -1L);
        if (id != -1L) {
            boolean returningFromPermission = getPreferences(MODE_PRIVATE).getBoolean(KEY_WAITING_PERMISSION, false);
            if (returningFromPermission) {
                getPreferences(MODE_PRIVATE).edit().remove(KEY_WAITING_PERMISSION).apply();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !getPackageManager().canRequestPackageInstalls()) {
                    Toast.makeText(this, "A instalação ainda não foi autorizada. Ative 'Permitir desta fonte' para o AVOVA GLOBAL e tente novamente.", Toast.LENGTH_LONG).show();
                    return;
                }
            }
            finishApkDownload(id);
        }
    }

    private void openExternalIntent(Intent intent) {
        intent.addCategory(Intent.CATEGORY_BROWSABLE);
        try { startActivity(intent); }
        catch (Exception e) {
            Toast.makeText(this, "Não há aplicativo compatível disponível para abrir este link.", Toast.LENGTH_LONG).show();
        }
    }

    private void openExternalMail(Uri uri) {
        Intent emailIntent = new Intent(Intent.ACTION_SENDTO, uri);
        try { startActivity(Intent.createChooser(emailIntent, "Enviar e-mail")); }
        catch (Exception e) {
            Toast.makeText(this, "Não foi encontrado um aplicativo de e-mail configurado neste aparelho.", Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == FILE_CHOOSER_REQUEST_CODE) {
            if (filePathCallback == null) return;
            Uri[] results = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
            filePathCallback.onReceiveValue(results);
            filePathCallback = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override protected void onSaveInstanceState(Bundle outState) {
        if (webView != null) webView.saveState(outState);
        super.onSaveInstanceState(outState);
    }

    @Override protected void onDestroy() {
        if (receiverRegistered) {
            try { unregisterReceiver(downloadReceiver); } catch (Exception ignored) {}
            receiverRegistered = false;
        }
        if (webView != null) webView.destroy();
        super.onDestroy();
    }

    @Override public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else super.onBackPressed();
    }
}
