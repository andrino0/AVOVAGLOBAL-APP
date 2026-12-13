package org.avovaglobal.app;

import android.app.Activity;
import android.app.DownloadManager;
import android.os.Environment;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.DownloadListener;
import android.webkit.WebSettings;
import android.view.ViewGroup;
import android.widget.Toast;
import android.graphics.Color;

import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;
import androidx.webkit.WebViewAssetLoader;

public class MainActivity extends Activity {
    private static final int FILE_CHOOSER_REQUEST_CODE = 1001;
    private WebView webView;
    private WebViewAssetLoader assetLoader;
    private ValueCallback<Uri[]> filePathCallback;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Desenha edge-to-edge e aplica os recuos reais do Android ao WebView.
        // Isso protege a câmera/status bar e a navegação inferior em Motorola,
        // Xiaomi e outros fabricantes, sem depender do CSS env() do WebView.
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
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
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
                Uri uri = request.getUrl();
                String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
                String host = uri.getHost();
                String path = uri.getPath() == null ? "" : uri.getPath();
                if ("mailto".equals(scheme)) {
                    openExternalMail(uri);
                    return true;
                }
                if ("tel".equals(scheme)) {
                    openExternalIntent(new Intent(Intent.ACTION_DIAL, uri));
                    return true;
                }
                if ("appassets.androidplatform.net".equals(host)) return false;
                if (path.endsWith(".apk") || path.contains("/releases/latest/download/AVOVAGLOBAL.apk")) {
                    openExternalDownload(uri);
                    return true;
                }
                return false;
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                Uri uri = Uri.parse(url);
                String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
                String path = uri.getPath() == null ? "" : uri.getPath();
                if ("mailto".equals(scheme)) {
                    openExternalMail(uri);
                    return true;
                }
                if ("tel".equals(scheme)) {
                    openExternalIntent(new Intent(Intent.ACTION_DIAL, uri));
                    return true;
                }
                if (path.endsWith(".apk") || path.contains("/releases/latest/download/AVOVAGLOBAL.apk")) {
                    openExternalDownload(uri);
                    return true;
                }
                return false;
            }
        });
        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, contentLength) -> {
            Uri uri = Uri.parse(url);
            String path = uri.getPath() == null ? "" : uri.getPath();
            if (path.endsWith(".apk") || "application/vnd.android.package-archive".equals(mimeType)) {
                openExternalDownload(uri);
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(
                WebView view,
                ValueCallback<Uri[]> filePathCallback,
                FileChooserParams fileChooserParams
            ) {
                if (MainActivity.this.filePathCallback != null) {
                    MainActivity.this.filePathCallback.onReceiveValue(null);
                }
                MainActivity.this.filePathCallback = filePathCallback;
                try {
                    Intent intent = fileChooserParams.createIntent();
                    startActivityForResult(intent, FILE_CHOOSER_REQUEST_CODE);
                    return true;
                } catch (Exception e) {
                    MainActivity.this.filePathCallback = null;
                    filePathCallback.onReceiveValue(null);
                    return false;
                }
            }
        });
        setContentView(webView);
        // Solicita os recuos depois que o WebView já está anexado à janela.
        ViewCompat.requestApplyInsets(webView);
        if (savedInstanceState == null) {
            webView.loadUrl("https://appassets.androidplatform.net/assets/index.html");
        } else {
            webView.restoreState(savedInstanceState);
        }
    }

    private void openExternalIntent(Intent intent) {
        intent.addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            startActivity(intent);
        } catch (Exception e) {
            Toast.makeText(this, "Não há aplicativo compatível disponível para abrir este link.", Toast.LENGTH_LONG).show();
        }
    }

    private void openExternalMail(Uri uri) {
        Intent emailIntent = new Intent(Intent.ACTION_SENDTO, uri);
        try {
            startActivity(Intent.createChooser(emailIntent, "Enviar e-mail"));
        } catch (Exception e) {
            Toast.makeText(this, "Não foi encontrado um aplicativo de e-mail configurado neste aparelho.", Toast.LENGTH_LONG).show();
        }
    }

    private void openExternalDownload(Uri uri) {
        // Abra o link no navegador primeiro: o GitHub precisa concluir seus
        // redirecionamentos antes de entregar o APK. Isso evita download preso
        // no WebView/DownloadManager sem feedback visível.
        Intent browserIntent = new Intent(Intent.ACTION_VIEW, uri);
        browserIntent.addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            startActivity(browserIntent);
            Toast.makeText(this, "Abrindo o navegador para baixar o AVOVA GLOBAL. Ao terminar, toque no APK para atualizar.", Toast.LENGTH_LONG).show();
            return;
        } catch (Exception browserError) {
            // Sem navegador disponível: tenta o gerenciador nativo como alternativa.
        }

        try {
            DownloadManager manager = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
            if (manager == null) throw new IllegalStateException("Gerenciador de downloads indisponível");
            DownloadManager.Request request = new DownloadManager.Request(uri);
            request.setTitle("AVOVA GLOBAL — atualização");
            request.setDescription("Baixando o instalador da versão mais recente.");
            request.setMimeType("application/vnd.android.package-archive");
            request.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            request.setAllowedOverMetered(true);
            request.setAllowedOverRoaming(true);
            request.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, "AVOVAGLOBAL.apk");
            manager.enqueue(request);
            Toast.makeText(this, "Download iniciado. Acompanhe pelas notificações do celular.", Toast.LENGTH_LONG).show();
        } catch (Exception downloadError) {
            Toast.makeText(this, "Não foi possível abrir o navegador nem iniciar o download. Verifique a conexão e tente novamente.", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == FILE_CHOOSER_REQUEST_CODE) {
            if (filePathCallback == null) return;
            Uri[] results = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
            filePathCallback.onReceiveValue(results);
            filePathCallback = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        if (webView != null) webView.saveState(outState);
        super.onSaveInstanceState(outState);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else super.onBackPressed();
    }
}
