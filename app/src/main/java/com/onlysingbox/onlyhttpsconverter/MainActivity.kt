package com.onlysingbox.onlyhttpsconverter

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.InetAddress
import java.net.Socket
import java.security.cert.X509Certificate
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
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
            text = "بررسی واقعی HTTPS Proxy بدون سرور واسط؛ شناسایی خودکار SNI در صورت امکان"
            textSize = 14f
            setPadding(0, 0, 0, 12)
        })

        proxiesInput = field("IP:PORT (هر خط یک سرور)").apply {
            minLines = 5
            gravity = Gravity.TOP
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        content.addView(proxiesInput, matchWidth())

        sniInput = field("SNI اختیاری؛ هر نام در یک خط").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        content.addView(sniInput, matchWidth())

        usernameInput = field("Username (اختیاری)")
        content.addView(usernameInput, matchWidth())

        passwordInput = field("Password (اختیاری)").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        content.addView(passwordInput, matchWidth())

        scanButton = Button(this).apply {
            text = "بررسی سرورها"
            setOnClickListener { startScan() }
        }
        content.addView(scanButton, matchWidth())

        resultsView = TextView(this).apply {
            text = "فقط سرورهایی نمایش داده می‌شوند که TLS و دستور CONNECT آن‌ها با موفقیت تأیید شود."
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
        setSingleLine(false)
        setPadding(12, 10, 12, 10)
    }

    private fun matchWidth() = LinearLayout.LayoutParams(-1, -2).apply {
        bottomMargin = 8
    }

    private data class ProxyAddress(val host: String, val port: Int)

    private fun parseProxy(line: String): ProxyAddress? {
        val value = line.trim()
            .replaceFirst(Regex("(?i)^https?://"), "")
            .substringBefore('/')
            .substringBefore('?')
        val separator = value.lastIndexOf(':')
        if (separator <= 0 || separator == value.lastIndex) return null
        val host = value.substring(0, separator).trim()
        val port = value.substring(separator + 1).toIntOrNull() ?: return null
        if (!isIpv4(host) || port !in 1..65535) return null
        return ProxyAddress(host, port)
    }

    private fun isIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            val number = part.toIntOrNull()
            number != null && number in 0..255 && part.isNotEmpty()
        }
    }

    private fun isDnsName(value: String): Boolean {
        if (value.length !in 1..253 || value.contains(':') || isIpv4(value)) return false
        return value.split('.').all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                label.first().isLetterOrDigit() && label.last().isLetterOrDigit() &&
                label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    private fun discoverPtrName(ip: String): String? {
        return try {
            val name = InetAddress.getByName(ip).canonicalHostName.trim().trimEnd('.')
            if (name.equals(ip, ignoreCase = true) || !isDnsName(name)) null else name
        } catch (_: Exception) {
            null
        }
    }

    private fun discoverCertificateNames(host: String, port: Int): List<String> {
        var raw: Socket? = null
        var tls: SSLSocket? = null
        return try {
            raw = Socket()
            raw.connect(InetSocketAddress(host, port), 2200)
            raw.soTimeout = 3000
            tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, host, port, true) as SSLSocket
            val params = tls.sslParameters
            params.endpointIdentificationAlgorithm = null
            params.serverNames = emptyList()
            tls.sslParameters = params
            tls.soTimeout = 3000
            tls.startHandshake()

            val certificate = tls.session.peerCertificates.firstOrNull() as? X509Certificate
            val names = certificate?.subjectAlternativeNames ?: emptyList()
            names.mapNotNull { entry ->
                if (entry.size >= 2 && entry[0] == 2) entry[1] as? String else null
            }.map { it.trim().trimEnd('.').lowercase(Locale.US) }
                .filter { !it.startsWith("*.") && isDnsName(it) }
                .distinct()
                .take(12)
        } catch (_: Exception) {
            emptyList()
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun startScan() {
        val lines = proxiesInput.text.toString().lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()

        if (lines.isEmpty()) {
            resultsView.text = "ابتدا حداقل یک IP:PORT وارد کن."
            return
        }

        val invalid = lines.filter { parseProxy(it) == null }
        val proxies = lines.mapNotNull { parseProxy(it) }.distinctBy { "${it.host}:${it.port}" }
        if (proxies.isEmpty()) {
            resultsView.text = "فرمت ورودی نامعتبر است. نمونه: 1.2.3.4:8080"
            return
        }

        val manualSnis = sniInput.text.toString().lines()
            .map { it.trim().trimEnd('.').lowercase(Locale.US) }
            .filter { isDnsName(it) }
            .distinct()

        val user = usernameInput.text.toString()
        val pass = passwordInput.text.toString()
        if (user.isEmpty() && pass.isNotEmpty()) {
            resultsView.text = "برای استفاده از رمز عبور، نام کاربری را هم وارد کن."
            return
        }

        scanButton.isEnabled = false
        resultsView.text = "در حال بررسی ${proxies.size} سرور...\nنتایج فقط پس از تأیید TLS و HTTPS CONNECT نمایش داده می‌شوند."

        val found = java.util.Collections.synchronizedList(mutableListOf<String>())
        val completed = AtomicInteger(0)
        val total = proxies.size

        proxies.forEach { proxy ->
            executor.submit {
                try {
                    val ptrName = discoverPtrName(proxy.host)
                    val ports = (listOf(proxy.port) + listOf(443, 8443, 9443, 8080, 3128, 8000, 8888)).distinct()

                    var match: String? = null
                    for (port in ports) {
                        val certificateNames = discoverCertificateNames(proxy.host, port)
                        val candidates: List<String?> =
                            (manualSnis + listOfNotNull(ptrName) + certificateNames).distinct() + listOf(null)
                        for (sni in candidates) {
                            if (testHttpsProxy(proxy.host, port, sni, user, pass)) {
                                val sniLabel = sni ?: "بدون SNI"
                                match = "IP: ${proxy.host}\nPORT: $port\nSNI: $sniLabel"
                                break
                            }
                        }
                        if (match != null) break
                    }
                    if (match != null) {
                        synchronized(found) {
                            if (!found.contains(match)) found.add(match)
                        }
                    }
                } catch (_: Exception) {
                    // A failed probe is intentionally not shown as a confirmed HTTPS proxy.
                }

                completed.incrementAndGet()
                runOnUiThread {
                    val currentDone = completed.get()
                    val snapshot = synchronized(found) { found.toList() }
                    resultsView.text = buildString {
                        append("بررسی‌شده: $currentDone از $total\n")
                        append("HTTPS Proxy تأییدشده: ${snapshot.size}\n\n")
                        if (snapshot.isNotEmpty()) append(snapshot.joinToString("\n\n"))
                        if (currentDone == total && snapshot.isEmpty()) {
                            append("هیچ HTTPS Proxy معتبری تأیید نشد.")
                        }
                        if (currentDone == total && invalid.isNotEmpty()) {
                            append("\n\nورودی نامعتبر و نادیده‌گرفته‌شده: ${invalid.size}")
                        }
                    }
                    if (currentDone == total) scanButton.isEnabled = true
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
            raw.connect(InetSocketAddress(host, port), 2500)
            raw.soTimeout = 3500

            val peerName = sni ?: host
            tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, peerName, port, true) as SSLSocket

            val params: SSLParameters = tls.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (sni != null) params.serverNames = listOf(SNIHostName(sni))
            tls.sslParameters = params
            tls.soTimeout = 3500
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

            val response = readHeader(tls)
            val statusLine = response.lineSequence().firstOrNull().orEmpty()
            Regex("^HTTP/\\d(?:\\.\\d)?\\s+200(?:\\s|$)")
                .containsMatchIn(statusLine)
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
