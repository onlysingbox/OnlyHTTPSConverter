package com.onlysingbox.onlyhttpsconverter

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Collections
import java.util.concurrent.Executors
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class MainActivity : Activity() {
    private val executor = Executors.newFixedThreadPool(4)
    private lateinit var proxiesInput: EditText
    private lateinit var sniInput: EditText
    private lateinit var usernameInput: EditText
    private lateinit var passwordInput: EditText
    private lateinit var resultsView: TextView
    private lateinit var scanButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(20, 20, 20, 20)
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        content.addView(TextView(this).apply {
            text = "OnlyHTTPSConverter"
            textSize = 25f
            setPadding(0, 0, 0, 8)
        })
        content.addView(TextView(this).apply {
            text = "HTTP Proxy Checker • TLS / HTTPS CONNECT"
            textSize = 13f
        })

        proxiesInput = field("IP:PORT (هر خط یک سرور)").apply {
            minLines = 5
            gravity = Gravity.TOP
        }
        content.addView(proxiesInput, matchWidth())

        sniInput = field("SNI اختیاری؛ هر نام در یک خط")
        content.addView(sniInput, matchWidth())

        usernameInput = field("Username (اختیاری)")
        content.addView(usernameInput, matchWidth())

        passwordInput = field("Password (اختیاری)").apply {
            inputType = 129
        }
        content.addView(passwordInput, matchWidth())

        scanButton = Button(this).apply {
            text = "بررسی سرورها"
            setOnClickListener { startScan() }
        }
        content.addView(scanButton, matchWidth())

        resultsView = TextView(this).apply {
            text = "نتایج بررسی اینجا نمایش داده می‌شود."
            textSize = 14f
            setTextIsSelectable(true)
            setPadding(0, 18, 0, 18)
        }
        content.addView(resultsView, matchWidth())

        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun field(hintText: String) = EditText(this).apply {
        hint = hintText
        textSize = 14f
        singleLine = false
        setPadding(12, 10, 12, 10)
    }

    private fun matchWidth() = LinearLayout.LayoutParams(-1, -2).apply {
        bottomMargin = 8
    }

    private data class ProxyAddress(val host: String, val port: Int)

    private fun parseProxy(line: String): ProxyAddress? {
        val parts = line.trim().split(":")
        if (parts.size != 2) return null
        val host = parts[0].trim()
        val port = parts[1].toIntOrNull() ?: return null
        if (host.isBlank() || port !in 1..65535) return null
        return ProxyAddress(host, port)
    }

    private fun startScan() {
        val lines = proxiesInput.text.toString().lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (lines.isEmpty()) {
            resultsView.text = "ابتدا حداقل یک IP:PORT وارد کن."
            return
        }

        val proxies = lines.mapNotNull { parseProxy(it) }
        if (proxies.isEmpty()) {
            resultsView.text = "فرمت ورودی نامعتبر است. نمونه: 1.2.3.4:8080"
            return
        }

        val snis = sniInput.text.toString().lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val user = usernameInput.text.toString()
        val pass = passwordInput.text.toString()

        scanButton.isEnabled = false
        resultsView.text = "در حال بررسی ${proxies.size} سرور..."
        val found = Collections.synchronizedList(mutableListOf<String>())
        val failures = Collections.synchronizedList(mutableListOf<String>())

        val jobs = proxies.map { proxy ->
            executor.submit {
                val candidatePorts = (listOf(proxy.port) + listOf(443, 8443, 9443, 8080, 3128, 8000, 8888)).distinct()
                var matched = false

                for (port in candidatePorts) {
                    val sniCandidates: List<String?> = if (snis.isEmpty()) listOf(null) else snis
                    for (sni in sniCandidates) {
                        if (testHttpsProxy(proxy.host, port, sni, user, pass)) {
                            found.add(
                                "IP: ${proxy.host}\nPORT: $port\nSNI: ${sni ?: "(بدون SNI)"}\nSTATUS: HTTPS CONNECT OK"
                            )
                            matched = true
                            break
                        }
                    }
                    if (matched) break
                }

                if (!matched) failures.add("${proxy.host}:${proxy.port} • HTTPS Proxy تأیید نشد")

                runOnUiThread {
                    val completed = found.size + failures.size
                    resultsView.text = buildString {
                        append("بررسی‌شده: $completed از ${proxies.size}\n")
                        append("تأییدشده: ${found.size}\n\n")
                        if (found.isNotEmpty()) append(found.joinToString("\n\n") + "\n\n")
                        if (failures.isNotEmpty()) append("موارد تأییدنشده:\n" + failures.joinToString("\n"))
                    }
                }
            }
        }

        executor.submit {
            jobs.forEach { it.get() }
            runOnUiThread {
                scanButton.isEnabled = true
                resultsView.text = buildString {
                    append("پایان بررسی: ${proxies.size} سرور\n")
                    append("HTTPS Proxy تأییدشده: ${found.size}\n\n")
                    if (found.isNotEmpty()) append(found.joinToString("\n\n") + "\n\n")
                    if (failures.isNotEmpty()) append("تأییدنشده‌ها:\n" + failures.joinToString("\n"))
                    append("\nنکته: نتیجه منفی قطعی نیست؛ ممکن است SNI مناسب در فهرست واردشده نباشد.")
                }
            }
        }
    }

    private fun testHttpsProxy(
        host: String,
        port: Int,
        sni: String?,
        username: String,
        password: String
    ): Boolean {
        var raw: Socket? = null
        var tls: SSLSocket? = null
        return try {
            raw = Socket()
            raw.connect(InetSocketAddress(host, port), 3500)
            raw.soTimeout = 4500

            val peerName = sni?.takeIf { it.isNotBlank() } ?: host
            tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, peerName, port, true) as SSLSocket

            val params: SSLParameters = tls.sslParameters
            if (!sni.isNullOrBlank()) {
                params.serverNames = listOf(SNIHostName(sni))
                params.endpointIdentificationAlgorithm = "HTTPS"
            }
            tls.sslParameters = params
            tls.soTimeout = 4500
            tls.startHandshake()

            val auth = if (username.isNotEmpty()) {
                val token = Base64.getEncoder().encodeToString(
                    "$username:$password".toByteArray(StandardCharsets.UTF_8)
                )
                "Proxy-Authorization: Basic $token\r\n"
            } else ""

            val request = "CONNECT example.com:443 HTTP/1.1\r\n" +
                "Host: example.com:443\r\n" +
                auth +
                "Proxy-Connection: Keep-Alive\r\n\r\n"
            tls.outputStream.write(request.toByteArray(StandardCharsets.US_ASCII))
            tls.outputStream.flush()

            val responseHeaders = readHeader(tls)
            val statusLine = responseHeaders.lineSequence().firstOrNull().orEmpty()
            statusLine.contains(" 200 ")
        } catch (_: Exception) {
            false
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun readHeader(socket: Socket): String {
        val output = ByteArrayOutputStream()
        val input = socket.getInputStream()
        var matched = 0
        val terminator = byteArrayOf(13, 10, 13, 10)

        while (output.size() < 16 * 1024) {
            val value = input.read()
            if (value < 0) break
            output.write(value)
            if (value.toByte() == terminator[matched]) {
                matched++
                if (matched == terminator.size) break
            } else {
                matched = if (value == 13) 1 else 0
            }
        }
        return output.toString("US-ASCII")
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
