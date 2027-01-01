/*
 * PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
 * Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
 * or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
 * and Identity Crisis material apply to that upstream material and are
 * reproduced in NOTICE and THIRD_PARTY_NOTICES.md.
 */

package com.pairipk.portable;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.webkit.DownloadListener;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class MainActivity extends Activity {
    private static final String TAG = "PairIPPatcher";
    private static final String PAYLOAD_VERSION = "11";
    private static final int REQ_FILE = 1001;
    private static final int REQ_PERM = 1002;

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private Process proc;
    private Thread logPump;
    private final Object logLock = new Object();
    private File logFile;
    private File runtimeDir;
    private int port = 8787;
    private File sharedRoot;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        webView = new WebView(this);
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(true);
        s.setDatabaseEnabled(true);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return false;
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return false;
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                try {
                    Intent i = new Intent(Intent.ACTION_GET_CONTENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("*/*");
                    startActivityForResult(Intent.createChooser(i, "Select file"), REQ_FILE);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
            }
        });
        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition, String mimetype, long contentLength) {
                startDownload(url);
            }
        });
        setContentView(webView);
        loadStatus("Preparing runtime...");
        requestPermissions(new String[]{
                "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.WRITE_EXTERNAL_STORAGE"
        }, REQ_PERM);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_PERM) {
            startRuntime();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_FILE) {
            if (filePathCallback == null) {
                super.onActivityResult(requestCode, resultCode, data);
                return;
            }
            Uri[] result = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                result = new Uri[]{data.getData()};
            }
            filePathCallback.onReceiveValue(result);
            filePathCallback = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (proc != null) {
            try {
                proc.destroy();
            } catch (Throwable ignored) {
            }
            proc = null;
        }
        super.onDestroy();
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String jsQuote(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' || c == '"') sb.append('\\').append(c);
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else sb.append(c);
        }
        sb.append('"');
        return sb.toString();
    }

    private void loadStatus(String msg) {
        String html = "<html><body style='margin:0;background:#0c1015;color:#e6edf3;font-family:sans-serif;padding:24px'>"
                + "<h2 style='color:#4da3ff;margin:0 0 12px'>PairIP Patcher</h2>"
                + "<p id='s' style='font-size:15px;line-height:1.5'>" + esc(msg) + "</p></body></html>";
        webView.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null);
    }

    private void updateStatus(final String msg) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    String js = "(function(){var e=document.getElementById('s');if(e)e.textContent=" + jsQuote(msg) + ";})()";
                    webView.evaluateJavascript(js, null);
                } catch (Throwable ignored) {
                }
            }
        });
    }

    private void showError(Throwable t) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        String detail = sw.toString();
        try {
            detail += "\n\nserver.log:\n" + tail(new File(getFilesDir(), "server.log"), 4000);
        } catch (Throwable ignored) {
        }
        final String html = "<html><body style='margin:0;background:#0c1015;color:#e6edf3;font-family:sans-serif;padding:24px'>"
                + "<h2 style='color:#ff9b9b'>Startup failed</h2>"
                + "<pre style='white-space:pre-wrap;word-break:break-word;background:#090d12;padding:12px;border-radius:10px;font-size:12px'>"
                + esc(detail) + "</pre></body></html>";
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                webView.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null);
            }
        });
    }

    private void startRuntime() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    prepareAndStart();
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            webView.loadUrl("http://127.0.0.1:" + port + "/");
                        }
                    });
                } catch (Throwable t) {
                    Log.e(TAG, "startup failed", t);
                    showError(t);
                }
            }
        }).start();
    }

    private static boolean mkdirs(File d) {
        return d.isDirectory() || d.mkdirs();
    }

    private static boolean hasText(File f, String text) {
        try {
            if (!f.isFile()) return false;
            FileInputStream in = new FileInputStream(f);
            byte[] b = new byte[(int) Math.min(f.length(), 256)];
            int n = in.read(b);
            in.close();
            return n > 0 && text.equals(new String(b, 0, n, "UTF-8").trim());
        } catch (Throwable t) {
            return false;
        }
    }

    private static void writeText(File f, String text) throws IOException {
        FileOutputStream out = new FileOutputStream(f);
        out.write(text.getBytes("UTF-8"));
        out.close();
    }

    private static String tail(File f, int maxBytes) {
        try {
            if (!f.isFile()) return "(no log)";
            long len = f.length();
            long start = Math.max(0, len - maxBytes);
            FileInputStream in = new FileInputStream(f);
            if (start > 0) in.skip(start);
            byte[] b = new byte[(int) (len - start)];
            int off = 0;
            while (off < b.length) {
                int n = in.read(b, off, b.length - off);
                if (n < 0) break;
                off += n;
            }
            in.close();
            return new String(b, 0, off, "UTF-8");
        } catch (Throwable t) {
            return "(log read failed: " + t + ")";
        }
    }

    private static void deleteRec(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File k : kids) deleteRec(k);
            }
        }
        f.delete();
    }

    private void extractPayload(File runtime) throws IOException {
        InputStream raw = getAssets().open("payload.zip");
        ZipInputStream zis = new ZipInputStream(new BufferedInputStream(raw));
        byte[] buf = new byte[65536];
        String base = runtime.getCanonicalPath() + File.separator;
        ZipEntry e;
        while ((e = zis.getNextEntry()) != null) {
            String name = e.getName();
            if (name.startsWith("/") || name.contains("..")) continue;
            File out = new File(runtime, name);
            if (!out.getCanonicalPath().startsWith(base)) continue;
            if (e.isDirectory()) {
                out.mkdirs();
                continue;
            }
            File parent = out.getParentFile();
            if (parent != null) parent.mkdirs();
            FileOutputStream fos = new FileOutputStream(out);
            int n;
            while ((n = zis.read(buf)) > 0) {
                fos.write(buf, 0, n);
            }
            fos.close();
        }
        zis.close();
    }

    private void chmodRuntime(File runtime) throws IOException, InterruptedException {
        String path = runtime.getAbsolutePath().replace("'", "'\\''");
        ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", "chmod -R 700 '" + path + "'");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        p.waitFor();
    }

    private boolean ensureWritable(File d) {
        try {
            if (!mkdirs(d)) return false;
            File t = new File(d, ".write-test");
            FileOutputStream out = new FileOutputStream(t);
            out.write(1);
            out.close();
            t.delete();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private File pickSharedRoot() {
        File[] cands = new File[]{
                new File("/sdcard/Download/PairIPPatcher"),
                new File("/storage/emulated/0/Download/PairIPPatcher")
        };
        for (File d : cands) {
            if (ensureWritable(d)) return d;
        }
        File ext = null;
        try {
            ext = getExternalFilesDir(null);
        } catch (Throwable ignored) {
        }
        File base = ext != null ? ext : getFilesDir();
        File fallback = new File(base, "PairIPPatcher");
        mkdirs(fallback);
        return fallback;
    }

    private void pickPort() {
        try {
            ServerSocket ss = new ServerSocket(0);
            port = ss.getLocalPort();
            ss.close();
        } catch (Throwable t) {
            port = 8787;
        }
    }

    private void startServer(File runtime) throws IOException {
        File py = new File(runtime, "py/bin/python3.14");
        File script = new File(runtime, "app/pairipk_ui.py");
        File tmp = new File(runtime, "tmp");
        File home = new File(runtime, "home");
        mkdirs(tmp);
        mkdirs(home);
        ProcessBuilder pb = new ProcessBuilder(py.getAbsolutePath(), script.getAbsolutePath(), "--no-open");
        pb.directory(new File(runtime, "app"));
        Map<String, String> env = pb.environment();
        File jre = new File(runtime, "jre");
        env.put("PYTHONHOME", new File(runtime, "py").getAbsolutePath());
        env.put("LD_LIBRARY_PATH",
                new File(runtime, "py/lib").getAbsolutePath() + ":"
                        + new File(runtime, "lib").getAbsolutePath() + ":"
                        + new File(jre, "lib").getAbsolutePath() + ":"
                        + new File(jre, "lib/server").getAbsolutePath());
        env.put("JAVA_HOME", jre.getAbsolutePath());
        env.put("JAVA_TOOL_OPTIONS", "-Djava.io.tmpdir=" + tmp.getAbsolutePath()
                + " -Duser.home=" + home.getAbsolutePath());
        env.put("TMPDIR", tmp.getAbsolutePath());
        env.put("HOME", home.getAbsolutePath());
        env.put("PATH", new File(runtime, "bin").getAbsolutePath() + ":/system/bin:/system/xbin");
        env.put("PAIRIPK_PORTABLE", "1");
        env.put("PAIRIPK_PREFIX", runtime.getAbsolutePath());
        env.put("PAIRIPK_SHARED_ROOT", sharedRoot.getAbsolutePath());
        env.put("PAIRIPK_WORK", new File(sharedRoot, "work").getAbsolutePath());
        env.put("PAIRIPK_OUT", new File(sharedRoot, "out").getAbsolutePath());
        env.put("PAIRIPK_PORT", String.valueOf(port));
        env.put("PAIRIPK_NO_OPEN", "1");
        env.put("LANG", "C.UTF-8");
        env.remove("LD_PRELOAD");
        pb.redirectErrorStream(true);
        logFile = new File(getFilesDir(), "server.log");
        try {
            new FileOutputStream(logFile, false).close();
        } catch (Throwable ignored) {
        }
        proc = pb.start();
        final Process p = proc;
        final File lf = logFile;
        logPump = new Thread(new Runnable() {
            @Override
            public void run() {
                FileOutputStream fos = null;
                try {
                    fos = new FileOutputStream(lf, true);
                    InputStream in = p.getInputStream();
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        synchronized (logLock) {
                            fos.write(buf, 0, n);
                            fos.flush();
                        }
                    }
                    in.close();
                } catch (Throwable ignored) {
                } finally {
                    try {
                        if (fos != null) fos.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        });
        logPump.setDaemon(true);
        logPump.start();
    }

    private static String readLimited(InputStream in, int max) throws IOException {
        byte[] buf = new byte[4096];
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        int n;
        while ((n = in.read(buf)) > 0) {
            if (bos.size() < max) bos.write(buf, 0, Math.min(n, max - bos.size()));
        }
        in.close();
        return new String(bos.toByteArray(), "UTF-8");
    }

    private String startupDiagnostics() {
        StringBuilder sb = new StringBuilder();
        sb.append("\n--- diagnostics ---\n");
        File rt = runtimeDir != null ? runtimeDir : new File(getFilesDir(), "runtime");
        String py = new File(rt, "py/bin/python3.14").getAbsolutePath();
        String libpy = new File(rt, "py/lib/libpython3.14.so").getAbsolutePath();
        String libsup = new File(rt, "py/lib/libandroid-support.so").getAbsolutePath();
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c",
                    "getprop ro.build.version.release; getprop ro.build.version.sdk; "
                    + "getprop ro.product.cpu.abilist; echo LD=$LD_LIBRARY_PATH; "
                    + "ls -l '" + py + "' '" + libpy + "' '" + libsup + "' 2>&1; uname -a");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = readLimited(p.getInputStream(), 2000);
            p.waitFor();
            sb.append(out).append("\n");
        } catch (Throwable t) {
            sb.append("diag error: ").append(t).append("\n");
        }
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/logcat", "-d", "-t", "120");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = readLimited(p.getInputStream(), 3000);
            p.waitFor();
            if (out.length() > 1500) out = out.substring(out.length() - 1500);
            sb.append("--- logcat tail ---\n").append(out).append("\n");
        } catch (Throwable ignored) {
        }
        return sb.toString();
    }

    private void waitServer() throws IOException, InterruptedException {
        File log = logFile != null ? logFile : new File(getFilesDir(), "server.log");
        long deadline = System.currentTimeMillis() + 30000;
        while (System.currentTimeMillis() < deadline) {
            if (proc != null) {
                boolean exited = false;
                int code = -1;
                try {
                    code = proc.exitValue();
                    exited = true;
                } catch (IllegalThreadStateException alive) {
                }
                if (exited) {
                    try {
                        if (logPump != null) logPump.join(400);
                    } catch (InterruptedException ignored) {
                    }
                    throw new IOException("server exited early with code " + code + "\n"
                            + tail(log, 4000) + startupDiagnostics());
                }
            }
            Socket s = null;
            try {
                s = new Socket("127.0.0.1", port);
                s.close();
                return;
            } catch (IOException e) {
                if (s != null) try {
                    s.close();
                } catch (Throwable ignored) {
                }
                Thread.sleep(200);
            }
        }
        throw new IOException("server did not listen on port " + port + " in time\n"
                + tail(log, 4000) + startupDiagnostics());
    }

    private void prepareAndStart() throws Exception {
        File files = getFilesDir();
        // Canonical path keeps TMPDIR/JAVA_HOME/HOME on one spelling even when
        // /data/user/0 and /data/data are symlinks to the same directory.
        final File runtime = new File(files, "runtime").getCanonicalFile();
        runtimeDir = runtime;
        File marker = new File(runtime, ".payload-version");
        if (!runtime.isDirectory() || !hasText(marker, PAYLOAD_VERSION)) {
            updateStatus("Extracting runtime (first launch, ~85 MB)...");
            deleteRec(runtime);
            mkdirs(runtime);
            extractPayload(runtime);
            chmodRuntime(runtime);
            writeText(marker, PAYLOAD_VERSION);
        } else {
            updateStatus("Checking runtime...");
            chmodRuntime(runtime);
        }
        deleteRec(new File(runtime, "tmp/pairipk-jobs"));
        mkdirs(new File(runtime, "tmp"));
        mkdirs(new File(runtime, "home"));
        sharedRoot = pickSharedRoot();
        mkdirs(new File(sharedRoot, "work"));
        mkdirs(new File(sharedRoot, "out"));
        pickPort();
        updateStatus("Starting local server...");
        startServer(runtime);
        updateStatus("Waiting for server...");
        waitServer();
    }

    private static String parseFilename(String cd) {
        if (cd != null) {
            int i = cd.indexOf("filename=\"");
            if (i >= 0) {
                int start = i + 10;
                int end = cd.indexOf('"', start);
                if (end > start) {
                    String name = cd.substring(start, end);
                    int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
                    if (slash >= 0) name = name.substring(slash + 1);
                    if (name.length() > 0 && !name.contains("..")) return name;
                }
            }
        }
        return "output.bin";
    }

    private void startDownload(final String url) {
        toast("Downloading output...");
        new Thread(new Runnable() {
            @Override
            public void run() {
                String msg;
                try {
                    HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
                    c.setConnectTimeout(15000);
                    c.setReadTimeout(180000);
                    int code = c.getResponseCode();
                    if (code != 200) throw new IOException("HTTP " + code);
                    String name = parseFilename(c.getHeaderField("Content-Disposition"));
                    File outDir = new File(sharedRoot, "out");
                    mkdirs(outDir);
                    File out = new File(outDir, name);
                    File tmp = new File(outDir, name + ".part");
                    InputStream in = c.getInputStream();
                    OutputStream fos = new FileOutputStream(tmp);
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) fos.write(buf, 0, n);
                    fos.close();
                    in.close();
                    if (out.exists()) out.delete();
                    if (!tmp.renameTo(out)) throw new IOException("rename failed");
                    msg = "Saved: " + out.getAbsolutePath();
                } catch (Throwable t) {
                    msg = "Download failed: " + t;
                }
                toast(msg);
            }
        }).start();
    }

    private void toast(final String msg) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    Toast.makeText(MainActivity.this, msg, Toast.LENGTH_LONG).show();
                } catch (Throwable ignored) {
                }
            }
        });
    }
}
