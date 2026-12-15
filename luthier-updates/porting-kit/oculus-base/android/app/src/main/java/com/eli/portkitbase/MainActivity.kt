package com.eli.portkitbase
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView
// 2D panel shell: loads bundled base panel; point HOST at PC/Mac PortKit
// on same Wi-Fi for live community ports/settings/repair APIs.
class MainActivity : Activity() {
 override fun onCreate(b: Bundle?) { super.onCreate(b)
  val w = WebView(this); w.settings.javaScriptEnabled = true
  w.settings.domStorageEnabled = true; setContentView(w)
  val host = intent.getStringExtra("host")
  if (host != null) w.loadUrl("http://$host:8791/oculus-base")
  else w.loadUrl("file:///android_asset/index.html") } }
