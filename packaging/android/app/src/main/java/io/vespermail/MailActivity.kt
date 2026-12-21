package io.vespermail

import android.app.Activity
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File

class MailActivity : Activity() {
    private var serviceHandle = 0L
    private var webView: WebView? = null
    private val dataDir by lazy { File(filesDir, "vesper-mail").also { if (!it.exists()) it.mkdirs() } }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (File(dataDir, "server.conf").isFile) startMailService() else showSetup()
    }

    override fun onStart() {
        super.onStart()
        if (File(dataDir, "server.conf").isFile && serviceHandle == 0L) startMailService()
    }

    override fun onStop() {
        stopMailService()
        super.onStop()
    }

    override fun onDestroy() {
        webView?.destroy()
        webView = null
        super.onDestroy()
    }

    private fun showSetup(message: String? = null) {
        val padding = (24 * resources.displayMetrics.density).toInt()
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, padding)
        }
        layout.addView(TextView(this).apply {
            setText(R.string.app_name)
            setTextAppearance(android.R.style.TextAppearance_Material_Headline)
        })
        layout.addView(TextView(this).apply {
            setText(R.string.setup_intro)
            setTextAppearance(android.R.style.TextAppearance_Material_Body1)
            setPadding(0, padding / 2, 0, padding / 2)
        })
        val mailboxName = field(R.string.mailbox_name, R.string.mailbox_name, false, 64)
        val identityRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            addView(mailboxName, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(TextView(this@MailActivity).apply {
                text = "@vesper.test"
                setTextAppearance(android.R.style.TextAppearance_Material_Body1)
                setPadding((8 * resources.displayMetrics.density).toInt(), 0, 0, 0)
            })
        }
        val password = field(R.string.account_password, R.string.account_password, true, 128)
        layout.addView(identityRow); layout.addView(password)
        layout.addView(TextView(this).apply {
            setText(R.string.local_mailbox_note)
            setTextAppearance(android.R.style.TextAppearance_Material_Body2)
        })
        val status = TextView(this).apply {
            val color = TypedValue()
            if (theme.resolveAttribute(android.R.attr.colorError, color, true)) setTextColor(color.data)
            text = message ?: ""
        }
        layout.addView(status)
        layout.addView(Button(this).apply {
            setText(R.string.create_mailbox)
            setOnClickListener {
                val pass = password.text.toString()
                val name = mailboxName.text.toString().trim()
                if (pass.toByteArray(Charsets.UTF_8).size !in 12..128 || name.isEmpty()) {
                    status.setText(R.string.password_invalid)
                    return@setOnClickListener
                }
                isEnabled = false
                Thread {
                    val secret = pass.toByteArray(Charsets.UTF_8)
                    val result = NativeBridge.createMailbox(
                        dataDir.absolutePath.toByteArray(Charsets.UTF_8),
                        name.toByteArray(Charsets.UTF_8),
                        secret
                    )
                    secret.fill(0)
                    runOnUiThread {
                        password.setText("")
                        if (result == 0) startMailService() else {
                            status.setText(R.string.setup_failed)
                            isEnabled = true
                        }
                    }
                }.start()
            }
        })
        val root = ScrollView(this).apply { isFillViewport = true; addView(layout) }
        applySystemInsets(root, padding)
        setContentView(root)
    }

    private fun field(label: Int, hint: Int, secret: Boolean, maxLength: Int): EditText = EditText(this).apply {
        contentDescription = getString(label)
        this.hint = getString(hint)
        inputType = if (secret) 0x81 else 0x00000021
        setSingleLine(true)
        filters = arrayOf(android.text.InputFilter.LengthFilter(maxLength))
    }

    private fun startMailService() {
        if (serviceHandle != 0L) return
        val handle = NativeBridge.startService(dataDir.absolutePath.toByteArray(Charsets.UTF_8))
        if (handle == 0L) { showFailure(getString(R.string.service_failed)); return }
        serviceHandle = handle
        val view = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val uri = request?.url ?: return true
                    return uri.scheme != "http" || uri.host != "127.0.0.1" || uri.port != 8080
                }
            }
            loadUrl("http://127.0.0.1:8080")
        }
        webView = view
        applySystemInsets(view, 0)
        setContentView(view)
    }

    private fun showFailure(message: String) {
        val padding = (24 * resources.displayMetrics.density).toInt()
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = android.view.Gravity.CENTER
            setPadding(padding, padding, padding, padding)
        }
        layout.addView(TextView(this).apply {
            setText(R.string.app_name)
            setTextAppearance(android.R.style.TextAppearance_Material_Headline)
        })
        layout.addView(TextView(this).apply { text = message; setPadding(0, padding / 2, 0, padding / 2) })
        layout.addView(Button(this).apply { setText(R.string.retry); setOnClickListener { startMailService() } })
        applySystemInsets(layout, padding)
        setContentView(layout)
    }

    private fun applySystemInsets(view: View, contentPadding: Int) {
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            view.setOnApplyWindowInsetsListener { target, insets ->
                val safe = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                val ime = insets.getInsets(WindowInsets.Type.ime())
                target.setPadding(
                    contentPadding + safe.left,
                    contentPadding + safe.top,
                    contentPadding + safe.right,
                    contentPadding + maxOf(safe.bottom, ime.bottom)
                )
                insets
            }
            view.requestApplyInsets()
        }
    }

    private fun stopMailService() {
        if (serviceHandle != 0L) {
            NativeBridge.stopService(serviceHandle)
            serviceHandle = 0L
        }
    }
}
