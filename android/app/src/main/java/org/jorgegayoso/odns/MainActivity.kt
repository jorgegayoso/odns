package org.jorgegayoso.odns

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/** One screen: the status and an on/off button. */
class MainActivity : Activity() {

    companion object {
        private const val REQUEST_VPN = 1
        private const val HELP =
            "ODNS hides the names of the sites you visit from your mobile or Wi-Fi provider.\n\n" +
                "To start it automatically and block lookups while it is off: Settings > " +
                "Network & internet > VPN > ODNS > Always-on VPN.\n\n" +
                "Keep Settings > Private DNS on Off or Automatic, and in Chrome set " +
                "\"Use secure DNS\" to off or \"current service provider\"."
    }

    private lateinit var status: TextView
    private lateinit var toggle: Button
    private val handler = Handler(Looper.getMainLooper())
    private val refresher = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (24 * resources.displayMetrics.density).toInt()
        status = TextView(this).apply {
            textSize = 20f
            gravity = Gravity.CENTER
        }
        toggle = Button(this).apply {
            setOnClickListener { onToggle() }
        }
        val help = TextView(this).apply {
            textSize = 14f
            text = HELP
            setPadding(0, pad, 0, 0)
        }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(pad, pad, pad, pad)
            addView(status)
            addView(toggle)
            addView(help)
        }
        setContentView(layout)
    }

    override fun onResume() {
        super.onResume()
        handler.post(refresher)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(refresher)
    }

    private fun onToggle() {
        if (OdnsVpnService.running) {
            startService(Intent(this, OdnsVpnService::class.java).setAction(OdnsVpnService.ACTION_STOP))
        } else {
            val consent = VpnService.prepare(this)
            if (consent != null) {
                startActivityForResult(consent, REQUEST_VPN)
            } else {
                startVpn()
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN && resultCode == RESULT_OK) {
            startVpn()
        }
    }

    private fun startVpn() {
        startService(Intent(this, OdnsVpnService::class.java).setAction(OdnsVpnService.ACTION_START))
    }

    private fun refresh() {
        val error = OdnsVpnService.lastError
        status.text = when {
            OdnsVpnService.running -> "ODNS is on\nYour lookups are encrypted"
            error != null -> "ODNS is off\n$error"
            else -> "ODNS is off"
        }
        toggle.text = if (OdnsVpnService.running) "Turn off" else "Turn on"
    }
}
