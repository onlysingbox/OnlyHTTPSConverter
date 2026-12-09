package com.onlysingbox.onlyhttpsconverter

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Collections
import java.util.Locale
import java.util.concurrent.Future
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class MainActivity : Activity() {
    private val executor = Executors.newFixedThreadPool(12)
    private val cancelled = AtomicBoolean(false)
    private val futures = Collections.synchronizedList(mutableListOf<Future<*>>())
    private val confirmed = Collections.synchronizedList(mutableListOf<ProxyAddress>())
    private val httpFindings = Collections.synchronizedList(mutableListOf<String>())
    private val httpsFindings = Collections.synchronizedList(mutableListOf<String>())
    private val httpSslFindings = Collections.synchronizedList(mutableListOf<String>())
    private val finalResults = Collections.synchronizedList(mutableListOf<String>())
    private val selectedSnis = Collections.synchronizedMap(mutableMapOf<String, String>())

    private lateinit var proxiesInput: EditText
    private lateinit var sniInput: EditText
    private lateinit var usernameInput: EditText
    private lateinit var passwordInput: EditText
    private lateinit var resultsView: TextView
    private lateinit var httpResultsView: LinearLayout
    private lateinit var httpsResultsView: LinearLayout
    private lateinit var httpSslResultsView: LinearLayout
    private lateinit var sniResultsView: LinearLayout
    private lateinit var scanButton: Button
    private lateinit var stopButton: Button
    private lateinit var sniButton: Button

    private enum class Stage { IDLE, SCANNING, FINDING_SNI }
    @Volatile private var stage = Stage.IDLE

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(12))
            setBackgroundColor(Color.rgb(242, 246, 252))
        }
        val pageScroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        content.addView(TextView(this).apply {
            text = "OnlyHTTPSConverter"
            textSize = 23f
            setTextColor(Color.rgb(26, 49, 84))
            setPadding(0, 0, 0, dp(6))
        }, matchWidth())

        content.addView(TextView(this).apply {
            text = "HTTP با TCP  ←  to HTTPS / to ssl  ←  SNI"
            textSize = 13f
            setTextColor(Color.rgb(80, 96, 120))
            setPadding(0, 0, 0, dp(8))
        }, matchWidth())

        proxiesInput = field("IP:PORT (هر خط یک سرور)").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            gravity = Gravity.TOP or Gravity.START
            setHorizontallyScrolling(false)
            isVerticalScrollBarEnabled = true
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            setOnTouchListener { view, event ->
                if (event.action == MotionEvent.ACTION_DOWN || event.action == MotionEvent.ACTION_MOVE) {
                    view.parent.requestDisallowInterceptTouchEvent(true)
                } else if (event.action == MotionEvent.ACTION_UP || event.action == MotionEvent.ACTION_CANCEL) {
                    view.parent.requestDisallowInterceptTouchEvent(false)
                }
                false
            }
        }
        styleField(proxiesInput)
        content.addView(proxiesInput, LinearLayout.LayoutParams(-1, dp(90)).apply { bottomMargin = dp(7) })

        sniInput = field("SNI دستی اختیاری؛ هر نام در یک خط").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 1
            maxLines = 2
        }
        styleField(sniInput)
        content.addView(sniInput, LinearLayout.LayoutParams(-1, dp(58)).apply { bottomMargin = dp(6) })

        val credentialsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        usernameInput = field("Username (اختیاری)").apply { textSize = 12f }
        styleField(usernameInput)
        passwordInput = field("Password (اختیاری)").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            textSize = 12f
        }
        styleField(passwordInput)
        credentialsRow.addView(usernameInput, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginEnd = dp(5) })
        credentialsRow.addView(passwordInput, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginStart = dp(5) })
        content.addView(credentialsRow, LinearLayout.LayoutParams(-1, dp(48)).apply { bottomMargin = dp(8) })

        scanButton = Button(this).apply {
            text = "شروع بررسی HTTP با TCP"
            setOnClickListener { startProxyScan() }
        }
        styleButton(scanButton, Color.rgb(37, 99, 235))
        content.addView(scanButton, matchWidth())

        stopButton = Button(this).apply {
            text = "توقف اسکن"
            isEnabled = false
            setOnClickListener { stopCurrentWork() }
        }
        styleButton(stopButton, Color.rgb(220, 70, 70))
        sniButton = Button(this).apply {
            text = "فقط پیدا کردن SNI"
            isEnabled = true
            setOnClickListener { startSniSearch() }
        }
        styleButton(sniButton, Color.rgb(124, 58, 237))
        val actionRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        actionRow.addView(stopButton, LinearLayout.LayoutParams(0, dp(46), 1f).apply { marginEnd = dp(4) })
        actionRow.addView(sniButton, LinearLayout.LayoutParams(0, dp(46), 1f).apply { marginStart = dp(4) })
        content.addView(actionRow, LinearLayout.LayoutParams(-1, dp(46)).apply { bottomMargin = dp(6) })

        resultsView = TextView(this).apply {
            text = "ابتدا IP:PORTها را وارد کن و مرحله اول را اجرا کن."
            textSize = 13f
            setTextColor(Color.rgb(35, 49, 72))
            setTextIsSelectable(true)
            gravity = Gravity.TOP or Gravity.RIGHT
            setPadding(dp(12), dp(12), dp(12), dp(16))
            background = rounded(Color.WHITE, dp(14), Color.rgb(220, 228, 240))
        }
        val statusScroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = true
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            background = rounded(Color.WHITE, dp(12), Color.rgb(205, 216, 232))
            addView(resultsView, FrameLayout.LayoutParams(-1, -2))
        }
        content.addView(statusScroll, LinearLayout.LayoutParams(-1, dp(66)).apply { bottomMargin = dp(8) })

        val resultGrid = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val topRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val bottomRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        httpResultsView = addResultCard(topRow, "HTTP", Color.rgb(219, 239, 255), Color.rgb(21, 101, 192))
        httpsResultsView = addResultCard(topRow, "HTTPS", Color.rgb(225, 248, 236), Color.rgb(22, 125, 75))
        httpSslResultsView = addResultCard(bottomRow, "HTTP + SSL", Color.rgb(255, 241, 218), Color.rgb(180, 103, 13))
        sniResultsView = addResultCard(bottomRow, "SNI", Color.rgb(242, 231, 255), Color.rgb(112, 55, 170))
        resultGrid.addView(topRow, LinearLayout.LayoutParams(-1, dp(250)).apply { bottomMargin = dp(8) })
        resultGrid.addView(bottomRow, LinearLayout.LayoutParams(-1, dp(250)))
        content.addView(resultGrid, matchWidth())

        pageScroll.addView(content)
        root.addView(pageScroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }


    private fun addResultCard(row: LinearLayout, title: String, fill: Int, accent: Int): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(fill, dp(13), accent)
            setPadding(dp(7), dp(7), dp(7), dp(7))
        }
        val heading = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        heading.addView(TextView(this).apply {
            text = title
            textSize = 13f
            setTextColor(accent)
            gravity = Gravity.CENTER
            setTypeface(null, android.graphics.Typeface.BOLD)
        }, LinearLayout.LayoutParams(0, dp(29), 1f))
        heading.addView(Button(this).apply {
            text = "پاک"
            textSize = 9f
            isAllCaps = false
            minWidth = 0
            minimumWidth = 0
            minimumHeight = dp(25)
            setPadding(dp(4), 0, dp(4), 0)
            backgroundTintList = ColorStateList.valueOf(Color.rgb(71, 85, 105))
            setTextColor(Color.WHITE)
            setOnClickListener {
                when (title) {
                    "HTTP" -> httpFindings.clear()
                    "HTTPS" -> { httpsFindings.clear(); confirmed.clear() }
                    "HTTP + SSL" -> httpSslFindings.clear()
                    "SNI" -> finalResults.clear()
                }
                refreshResultCards()
            }
        }, LinearLayout.LayoutParams(dp(38), dp(25)))
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(5), dp(5), dp(5), dp(5))
        }
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = true
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            isNestedScrollingEnabled = true
            background = rounded(Color.argb(150, 255, 255, 255), dp(9))
            setOnTouchListener { view, event ->
                when (event.action) {
                    MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> view.parent.requestDisallowInterceptTouchEvent(true)
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> view.parent.requestDisallowInterceptTouchEvent(false)
                }
                false
            }
            addView(body, FrameLayout.LayoutParams(-1, -2))
        }
        card.addView(heading, LinearLayout.LayoutParams(-1, -2))
        card.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER }
        when (title) {
            "HTTP" -> {
                actions.addView(rowAction("to HTTPS", Color.rgb(14, 165, 233)) { runBulkHttps() }, LinearLayout.LayoutParams(0, dp(30), 1f).apply { marginEnd = dp(3) })
                actions.addView(rowAction("to ssl", Color.rgb(217, 119, 6)) { runBulkSsl() }, LinearLayout.LayoutParams(0, dp(30), 1f).apply { marginStart = dp(3) })
            }
            "HTTPS" -> actions.addView(rowAction("SNI", Color.rgb(124, 58, 237)) { runBulkSni("h") }, LinearLayout.LayoutParams(-1, dp(30)))
            "HTTP + SSL" -> actions.addView(rowAction("SNI", Color.rgb(124, 58, 237)) { runBulkSni("s") }, LinearLayout.LayoutParams(-1, dp(30)))
        }
        if (actions.childCount > 0) card.addView(actions, LinearLayout.LayoutParams(-1, dp(34)))
        row.addView(card, LinearLayout.LayoutParams(0, -1, 1f).apply {
            if (row.childCount == 0) marginEnd = dp(5) else marginStart = dp(5)
        })
        return body
    }

    private fun refreshResultCards() {
        if (!::httpResultsView.isInitialized) return
        renderResultItems(httpResultsView, synchronized(httpFindings) { httpFindings.toList() }, "—", "http")
        renderResultItems(httpsResultsView, synchronized(httpsFindings) { httpsFindings.toList() }, "—", "https")
        renderResultItems(httpSslResultsView, synchronized(httpSslFindings) { httpSslFindings.toList() }, "—", "ssl")
        renderResultItems(sniResultsView, synchronized(finalResults) { finalResults.toList() }, "—", "sni")
    }

    private fun renderResultItems(container: LinearLayout, items: List<String>, empty: String, protocol: String) {
        container.removeAllViews()
        if (items.isEmpty()) {
            container.addView(TextView(this).apply {
                text = empty
                textSize = 11f
                setTextColor(Color.rgb(85, 99, 119))
                gravity = Gravity.CENTER
                setPadding(dp(5), dp(12), dp(5), dp(12))
            }, LinearLayout.LayoutParams(-1, -2))
            return
        }
        items.forEach { item ->
            val shownValue = if (protocol == "sni") item else
                item.replace(Regex("^(?:HTTP|HTTPS|SSL):\\s*"), "")
            val line = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(5), dp(3), dp(3), dp(3))
                background = rounded(Color.argb(110, 255, 255, 255), dp(8), Color.argb(55, 100, 116, 139))
            }
            val label = TextView(this).apply {
                text = shownValue
                textSize = 10.5f
                setTextColor(Color.rgb(30, 41, 59))
                setSingleLine(true)
                setHorizontallyScrolling(true)
                gravity = Gravity.CENTER_VERTICAL or Gravity.LEFT
            }
            val copyButton = Button(this).apply {
                text = "کپی"
                textSize = 9f
                isAllCaps = false
                minWidth = 0
                minimumWidth = 0
                minimumHeight = dp(29)
                setPadding(dp(5), 0, dp(5), 0)
                backgroundTintList = ColorStateList.valueOf(Color.rgb(51, 65, 85))
                setTextColor(Color.WHITE)
                setOnClickListener {
                    val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("result", shownValue))
                    Toast.makeText(this@MainActivity, "کپی شد", Toast.LENGTH_SHORT).show()
                }
            }
            line.addView(label, LinearLayout.LayoutParams(0, dp(34), 1f))
            line.addView(copyButton, LinearLayout.LayoutParams(dp(35), dp(29)).apply { marginStart = dp(2) })
            container.addView(line, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(5) })
        }
    }

    private fun rowAction(title: String, color: Int, action: () -> Unit): Button =
        Button(this).apply {
            text = title
            textSize = 8f
            isAllCaps = false
            minWidth = 0
            minimumWidth = 0
            minimumHeight = dp(27)
            setPadding(dp(1), 0, dp(1), 0)
            backgroundTintList = ColorStateList.valueOf(color)
            setTextColor(Color.WHITE)
            setOnClickListener { action() }
        }

    private fun runBulkHttps() = runAddressChecks("h") { p, u, w -> testHttpsProxy(p.host, p.port, null, u, w, false) }
    private fun runBulkSsl() = runAddressChecks("s") { p, _, _ -> testTlsHandshake(p.host, p.port) }

    private fun runAddressChecks(kind: String, check: (ProxyAddress, String, String) -> Boolean) {
        if (stage != Stage.IDLE) return
        val addresses = synchronized(httpFindings) { httpFindings.toList() }
            .mapNotNull { parseProxy(it.substringAfter("HTTP:").trim()) }.distinctBy { "${it.host}:${it.port}" }
        if (addresses.isEmpty()) { Toast.makeText(this, "ابتدا HTTP را با TCP بررسی کن", Toast.LENGTH_SHORT).show(); return }
        val user = usernameInput.text.toString()
        val pass = passwordInput.text.toString()
        cancelled.set(false); futures.clear(); stage = Stage.SCANNING
        stopButton.isEnabled = true; scanButton.isEnabled = false
        val done = AtomicInteger(0); val found = AtomicInteger(0)
        addresses.forEach { proxy ->
            futures.add(executor.submit {
                try {
                    if (!cancelled.get() && check(proxy, user, pass)) {
                        found.incrementAndGet()
                        if (kind == "h") {
                            synchronized(confirmed) { if (confirmed.none { it.host == proxy.host && it.port == proxy.port }) confirmed.add(proxy) }
                            synchronized(httpsFindings) { val v = "HTTPS: ${proxy.host}:${proxy.port}"; if (!httpsFindings.contains(v)) httpsFindings.add(v) }
                        } else synchronized(httpSslFindings) { val v = "SSL: ${proxy.host}:${proxy.port}"; if (!httpSslFindings.contains(v)) httpSslFindings.add(v) }
                    }
                } finally {
                    val n = done.incrementAndGet()
                    runOnUiThread {
                        resultsView.text = "to ${if (kind == "h") "HTTPS" else "ssl"}: $n / ${addresses.size} | پیدا شده: ${found.get()}"
                        refreshResultCards()
                        if (n == addresses.size) finishBulkCheck()
                    }
                }
            })
        }
    }

    private fun finishBulkCheck() {
        if (stage != Stage.SCANNING) return
        stage = Stage.IDLE; stopButton.isEnabled = false; scanButton.isEnabled = true; sniButton.isEnabled = true
        refreshResultCards()
    }

    private fun runBulkSni(source: String) {
        val list = if (source == "h") synchronized(confirmed) { confirmed.toList() }
        else synchronized(httpSslFindings) { httpSslFindings.toList() }.mapNotNull { parseProxy(it.substringAfter("SSL:").trim()) }
        searchSniBatch(list, source)
    }

    private fun searchSniForAddress(address: String) { parseProxy(address)?.let { searchSniBatch(listOf(it), "h") } }

    private fun fetchIranSniCandidates(): List<String> {
        val sources = listOf(
            "https://raw.githubusercontent.com/NetScanner-X/SNI_Scanner/main/sni_lists/iran.txt",
            "https://cdn.jsdelivr.net/gh/NetScanner-X/SNI_Scanner@main/sni_lists/iran.txt"
        )
        for (source in sources) {
            var connection: HttpURLConnection? = null
            try {
                connection = URL(source).openConnection() as HttpURLConnection
                connection.connectTimeout = 7000
                connection.readTimeout = 7000
                connection.requestMethod = "GET"
                connection.setRequestProperty("User-Agent", "OnlyHTTPSConverter/1.1.7")
                if (connection.responseCode !in 200..299) continue
                val names = connection.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.map { it.trim().trimEnd('.').lowercase(Locale.US) }
                        .filter { it.isNotEmpty() && !it.startsWith("#") && isDnsName(it) }
                        .distinct().toList()
                }
                if (names.isNotEmpty()) return names
            } catch (_: Exception) {
                // Try the next public mirror.
            } finally {
                connection?.disconnect()
            }
        }
        return emptyList()
    }

    private fun searchSniBatch(proxies: List<ProxyAddress>, source: String) {
        if (stage != Stage.IDLE || proxies.isEmpty()) return
        val manual = sniInput.text.toString().lines().map { it.trim().trimEnd('.').lowercase(Locale.US) }.filter { isDnsName(it) }
        val user = usernameInput.text.toString()
        val pass = passwordInput.text.toString()
        cancelled.set(false)
        synchronized(finalResults) { finalResults.clear() }
        stage = Stage.FINDING_SNI
        stopButton.isEnabled = true
        scanButton.isEnabled = false
        sniButton.isEnabled = false
        resultsView.text = "دریافت فهرست SNI ایران از اینترنت..."
        futures.add(executor.submit {
            val online = fetchIranSniCandidates()
            val names = (online + manual).distinct()
            if (names.isEmpty() || cancelled.get()) {
                runOnUiThread {
                    if (stage == Stage.FINDING_SNI) {
                        resultsView.text = if (online.isEmpty()) "دریافت فهرست SNI ناموفق بود؛ اتصال اینترنت را بررسی کن." else "جست‌وجو متوقف شد."
                        finishSniStage()
                    }
                }
                return@submit
            }
            val done = AtomicInteger(0)
            proxies.forEach { proxy ->
                if (cancelled.get()) return@forEach
                futures.add(executor.submit {
                    try {
                        for (name in names) {
                            if (cancelled.get() || Thread.currentThread().isInterrupted) break
                            // HTTPS requires CONNECT; HTTP+SSL validates the TLS SNI certificate.
                            val valid = if (source == "h") {
                                testHttpsProxy(proxy.host, proxy.port, name, user, pass, true)
                            } else {
                                testTlsSni(proxy.host, proxy.port, name)
                            }
                            if (valid) {
                                synchronized(finalResults) {
                                    val value = "$source $name"
                                    if (!finalResults.contains(value)) finalResults.add(value)
                                }
                                break
                            }
                        }
                    } finally {
                        val n = done.incrementAndGet()
                        runOnUiThread {
                            if (stage == Stage.FINDING_SNI) {
                                resultsView.text = "SNI $source: $n / ${proxies.size} | دامنه‌های بررسی‌شده: ${names.size}"
                                refreshResultCards()
                                if (n == proxies.size) finishSniStage()
                            }
                        }
                    }
                })
            }
        })
    }

    // A standalone candidate is accepted only after a verified TLS handshake
    // and a real HTTP response from that hostname on the user's current network.
    private fun testDirectSniCandidate(domain: String): Long? {
        var tls: SSLSocket? = null
        return try {
            val started = System.nanoTime()
            tls = createTlsSocket(domain, 443, domain, verifyHostname = true)
            tls.soTimeout = 4500
            tls.startHandshake()
            tls.outputStream.write((
                "GET / HTTP/1.1\r\n" +
                "Host: $domain\r\n" +
                "User-Agent: OnlyHTTPSConverter/1.1.7\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(StandardCharsets.US_ASCII))
            tls.outputStream.flush()
            val statusLine = readHeader(tls).lineSequence().firstOrNull().orEmpty()
            val code = Regex("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})(?:\\s|$)")
                .find(statusLine)?.groupValues?.getOrNull(1)?.toIntOrNull()
            if (code != null && code in 200..399) (System.nanoTime() - started) / 1_000_000 else null
        } catch (_: Exception) {
            null
        } finally {
            try { tls?.close() } catch (_: Exception) {}
        }
    }

    private fun testTlsSni(host: String, port: Int, sni: String): Boolean {
        var tls: SSLSocket? = null
        return try {
            tls = createTlsSocket(host, port, sni, verifyHostname = true)
            tls.startHandshake()
            true
        } catch (_: Exception) {
            false
        } finally {
            try { tls?.close() } catch (_: Exception) {}
        }
    }
    private fun testTlsHandshake(host: String, port: Int): Boolean {
        var tls: SSLSocket? = null
        return try {
            tls = createTlsSocket(host, port, null, verifyHostname = false)
            tls.startHandshake()
            true
        } catch (_: Exception) {
            false
        } finally {
            try { tls?.close() } catch (_: Exception) {}
        }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun field(hintText: String) = EditText(this).apply {
        hint = hintText
        textSize = 13f
        setSingleLine(false)
        setPadding(dp(10), dp(7), dp(10), dp(7))
    }

    private fun rounded(fill: Int, radius: Int, stroke: Int = fill) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = radius.toFloat()
        setStroke(dp(1), stroke)
    }

    private fun styleField(view: EditText) {
        view.setTextColor(Color.rgb(30, 41, 59))
        view.setHintTextColor(Color.rgb(130, 145, 165))
        view.background = rounded(Color.WHITE, dp(12), Color.rgb(205, 216, 232))
    }

    private fun styleButton(button: Button, color: Int) {
        button.backgroundTintList = ColorStateList.valueOf(color)
        button.setTextColor(Color.WHITE)
        button.textSize = 13f
        button.isAllCaps = false
        button.minimumHeight = dp(48)
        button.setPadding(dp(12), dp(8), dp(12), dp(8))
    }

    private fun matchWidth() = LinearLayout.LayoutParams(-1, -2).apply {
        bottomMargin = dp(5)
    }

    private data class ProxyAddress(val host: String, val port: Int)

    // Accept plain IP:PORT as well as URL forms such as
    // http://1.2.3.4:8080 and https://1.2.3.4:8443.
    // Ignore optional URL paths, query strings, fragments, and copy/paste wrappers.
    private fun normalizeProxyText(value: String): String {
        return buildString(value.length) {
            value.forEach { ch ->
                when {
                    Character.digit(ch, 10) in 0..9 -> append(Character.digit(ch, 10))
                    ch == '：' -> append(':')
                    ch == '．' || ch == '。' -> append('.')
                    ch == '\u200B' || ch == '\u200C' || ch == '\u200D' ||
                        ch == '\u2060' || ch == '\uFEFF' -> Unit
                    else -> append(ch)
                }
            }
        }
    }

    private fun parseProxy(line: String): ProxyAddress? {
        val cleaned = normalizeProxyText(line)
            .trim()
            .removePrefix("```")
            .removeSuffix("```")
            .trim()
            .substringBefore("|")
            .substringBefore(" (")
            .trim()
            .trim('"', '\'', ',', ';')
        if (cleaned.isEmpty()) return null

        val withoutScheme = cleaned.replaceFirst(Regex("(?i)^(?:http|https)://"), "")
        val authority = withoutScheme.substringBefore('#').substringBefore('?')
            .substringBefore('/').trim()
        val match = Regex("^([0-9]{1,3}(?:\\.[0-9]{1,3}){3})\\s*:\\s*([0-9]{1,5})$")
            .matchEntire(authority) ?: return null
        val host = match.groupValues[1]
        val port = match.groupValues[2].toIntOrNull() ?: return null
        if (!isIpv4(host) || port !in 1..65535) return null
        return ProxyAddress(host, port)
    }

    private fun parseProxyBatch(raw: String): Pair<List<ProxyAddress>, Int> {
        val unique = linkedMapOf<String, ProxyAddress>()
        var invalid = 0
        raw.split('\\n').forEach { original ->
            val line = normalizeProxyText(original).trim().trimEnd('\\r')
            if (line.isBlank() || line.trim() in setOf("```", "```text", "```txt")) return@forEach
            val proxy = parseProxy(line)
            if (proxy == null) {
                invalid++
            } else {
                unique["${proxy.host}:${proxy.port}"] = proxy
            }
        }
        return unique.values.toList() to invalid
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

    private fun discoverPtrName(ip: String): String? = try {
        val name = InetAddress.getByName(ip).canonicalHostName.trim().trimEnd('.')
        if (name.equals(ip, ignoreCase = true) || !isDnsName(name)) null else name
    } catch (_: Exception) { null }

    private fun discoverCertificateNames(host: String, port: Int, sni: String? = null): List<String> {
        var socket: SSLSocket? = null
        return try {
            socket = createTlsSocket(host, port, sni, verifyHostname = false)
            socket.startHandshake()
            val certificate = socket.session.peerCertificates.firstOrNull() as? X509Certificate
            certificate?.subjectAlternativeNames.orEmpty().mapNotNull { entry ->
                if (entry.size >= 2 && entry[0] == 2) entry[1] as? String else null
            }.map { it.trim().trimEnd('.').lowercase(Locale.US) }
                .filter { !it.startsWith("*.") && isDnsName(it) }
                .distinct().take(20)
        } catch (_: Exception) {
            emptyList()
        } finally {
            try { socket?.close() } catch (_: Exception) {}
        }
    }

    private fun createTlsSocket(
        host: String,
        port: Int,
        sni: String?,
        verifyHostname: Boolean
    ): SSLSocket {
        val raw = Socket()
        try {
            raw.connect(InetSocketAddress(host, port), 2200)
            raw.soTimeout = 3000
            val peer = sni ?: host
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, peer, port, true) as SSLSocket
            val params: SSLParameters = tls.sslParameters
            params.endpointIdentificationAlgorithm = if (verifyHostname) "HTTPS" else null
            params.serverNames = if (sni != null) listOf(SNIHostName(sni)) else emptyList()
            tls.sslParameters = params
            tls.soTimeout = 3000
            return tls
        } catch (e: Exception) {
            try { raw.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun startProxyScan() {
        if (stage != Stage.IDLE) return
        val (proxies, invalidCount) = parseProxyBatch(proxiesInput.text.toString())
        if (proxies.isEmpty()) {
            resultsView.text = "هیچ IP:PORT معتبری پیدا نشد. نمونه صحیح: 200.52.157.138:999\\nخطوط نامعتبر: $invalidCount"
            return
        }
        resultsView.text = "ورودی‌ها خوانده شد: ${proxies.size} سرور یکتا | خطوط نامعتبر: $invalidCount\\nاکنون تست اتصال و URL انجام می‌شود."
        cancelled.set(false); futures.clear(); httpFindings.clear(); httpsFindings.clear(); httpSslFindings.clear(); finalResults.clear(); confirmed.clear()
        stage = Stage.SCANNING; scanButton.isEnabled = false; sniButton.isEnabled = false; stopButton.isEnabled = true
        val done = AtomicInteger(0); val found = AtomicInteger(0)
        proxies.forEach { proxy ->
            futures.add(executor.submit {
                try {
                    val delay = if (!cancelled.get()) testHttpProxy(proxy.host, proxy.port, usernameInput.text.toString(), passwordInput.text.toString()) else null
                    if (delay != null) {
                        synchronized(httpFindings) { httpFindings.add("HTTP: ${proxy.host}:${proxy.port} | ${delay}ms") }
                        found.incrementAndGet()
                    }
                }
                finally {
                    val n = done.incrementAndGet()
                    runOnUiThread {
                        resultsView.text = "URL Test شبیه NekoBox: $n / ${proxies.size} | پاسخ‌گو: ${found.get()} | ورودی نامعتبر: $invalidCount"
                        refreshResultCards()
                        if (n == proxies.size) finishStageOne(invalidCount)
                    }
                }
            })
        }
    }

    private fun finishStageOne(invalidCount: Int) {
        if (stage != Stage.SCANNING) return
        stage = Stage.IDLE
        stopButton.isEnabled = false
        scanButton.isEnabled = true
        val snapshot = synchronized(confirmed) { confirmed.toList() }
        val httpSnapshot = synchronized(httpFindings) { httpFindings.toList() }
        val httpsSnapshot = synchronized(httpsFindings) { httpsFindings.toList() }
        refreshResultCards()
        resultsView.text = buildString {
            append("بررسی URL Test تمام شد. HTTP: ${httpSnapshot.size}")
            sniButton.isEnabled = true
            if (invalidCount > 0) append("\nورودی نامعتبر: $invalidCount")
            if (cancelled.get()) append("\nاسکن به درخواست شما متوقف شد.")
        }
    }

    private fun startSniSearch() {
        if (stage != Stage.IDLE) return
        cancelled.set(false)
        synchronized(finalResults) { finalResults.clear() }
        futures.clear()
        stage = Stage.FINDING_SNI
        stopButton.isEnabled = true
        scanButton.isEnabled = false
        sniButton.isEnabled = false
        resultsView.text = "دریافت دامنه‌های کاندید ایران و تست واقعی TLS/HTTPS..."
        futures.add(executor.submit {
            val candidates = fetchIranSniCandidates().take(400)
            if (candidates.isEmpty() || cancelled.get()) {
                runOnUiThread {
                    if (stage == Stage.FINDING_SNI) {
                        resultsView.text = "دریافت فهرست SNI ایران ناموفق بود؛ اینترنت را بررسی کن."
                        finishSniStage()
                    }
                }
                return@submit
            }
            val done = AtomicInteger(0)
            val good = AtomicInteger(0)
            candidates.forEach { domain ->
                if (cancelled.get()) return@forEach
                futures.add(executor.submit {
                    try {
                        val latency = if (!cancelled.get()) testDirectSniCandidate(domain) else null
                        if (latency != null) {
                            synchronized(finalResults) {
                                val value = "d $domain"
                                if (!finalResults.contains(value)) finalResults.add(value)
                            }
                            good.incrementAndGet()
                        }
                    } finally {
                        val n = done.incrementAndGet()
                        runOnUiThread {
                            if (stage == Stage.FINDING_SNI) {
                                resultsView.text = "تست واقعی SNI ایران: $n / ${candidates.size} | سالم: ${good.get()}"
                                refreshResultCards()
                                if (n == candidates.size) finishSniStage()
                            }
                        }
                    }
                })
            }
        })
    }

    private fun finishSniStage() {
        if (stage != Stage.FINDING_SNI) return
        stage = Stage.IDLE
        stopButton.isEnabled = false
        scanButton.isEnabled = true
        sniButton.isEnabled = true
        val sniSnapshot = synchronized(finalResults) { finalResults.toList() }
        resultsView.text = when {
            sniSnapshot.isNotEmpty() -> "SNI:\n" + sniSnapshot.joinToString("\n")
            cancelled.get() -> "جست‌وجوی SNI متوقف شد."
            resultsView.text.toString().contains("ناموفق") -> resultsView.text.toString()
            else -> "SNI معتبر پیدا نشد."
        }
    }

    private fun stopCurrentWork() {
        if (stage == Stage.IDLE) return
        cancelled.set(true)
        synchronized(futures) { futures.forEach { it.cancel(true) } }
        stopButton.isEnabled = false
        resultsView.text = resultsView.text.toString() + "\n\nدرخواست توقف ثبت شد..."
        // Cancelled tasks may not reach their finally blocks, so restore controls here.
        val oldStage = stage
        stage = Stage.IDLE
        scanButton.isEnabled = true
        sniButton.isEnabled = true
        stopButton.isEnabled = false
        resultsView.text = resultsView.text.toString().replace("\n\nدرخواست توقف ثبت شد...", "\n\nاسکن متوقف شد.")
    }

    private fun parsePortCandidates(raw: String): List<Int> {
        val ports = linkedSetOf<Int>()
        raw.split(',', ';', ' ', '\n', '\t').filter { it.isNotBlank() }.forEach { token ->
            val range = Regex("^(\\d{1,5})-(\\d{1,5})$").matchEntire(token.trim())
            if (range != null) {
                val first = range.groupValues[1].toIntOrNull() ?: return@forEach
                val last = range.groupValues[2].toIntOrNull() ?: return@forEach
                if (first in 1..65535 && last in first..65535 && last - first <= 100) {
                    for (port in first..last) ports.add(port)
                }
            } else token.trim().toIntOrNull()?.takeIf { it in 1..65535 }?.let { ports.add(it) }
        }
        return ports.toList().take(120)
    }

    // NekoBox-style URL test: HTTP CONNECT + TLS + generate_204 response.
    private fun testHttpProxy(host: String, port: Int, username: String, password: String): Long? {
        val socket = Socket()
        var tls: SSLSocket? = null
        return try {
            val started = System.nanoTime()
            socket.connect(InetSocketAddress(host, port), 3500)
            socket.soTimeout = 5000
            val auth = if (username.isNotEmpty()) {
                val token = Base64.getEncoder().encodeToString("$username:$password".toByteArray(StandardCharsets.UTF_8))
                "Proxy-Authorization: Basic $token\r\n"
            } else ""
            socket.outputStream.write((
                "CONNECT www.gstatic.com:443 HTTP/1.1\r\n" +
                "Host: www.gstatic.com:443\r\n" + auth +
                "Proxy-Connection: Keep-Alive\r\n\r\n"
            ).toByteArray(StandardCharsets.US_ASCII))
            socket.outputStream.flush()
            val connectLine = readHeader(socket).lineSequence().firstOrNull().orEmpty()
            if (!Regex("^HTTP/\\d(?:\\.\\d)?\\s+200(?:\\s|$)").containsMatchIn(connectLine)) return null

            tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, "www.gstatic.com", 443, true) as SSLSocket
            tls.soTimeout = 5000
            tls.startHandshake()
            tls.outputStream.write((
                "GET /generate_204 HTTP/1.1\r\n" +
                "Host: www.gstatic.com\r\n" +
                "User-Agent: OnlyHTTPSConverter/1.1.7\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(StandardCharsets.US_ASCII))
            tls.outputStream.flush()
            val status = readHeader(tls).lineSequence().firstOrNull().orEmpty()
            if (Regex("^HTTP/\\d(?:\\.\\d)?\\s+204(?:\\s|$)").containsMatchIn(status)) {
                (System.nanoTime() - started) / 1_000_000
            } else null
        } catch (_: Exception) {
            null
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun testTcp(host: String, port: Int): Boolean {
        val socket = Socket()
        return try {
            socket.connect(InetSocketAddress(host, port), 1800)
            true
        } catch (_: Exception) {
            false
        } finally {
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun testUrlThroughHttpsProxy(
        proxy: ProxyAddress,
        proxySni: String?,
        username: String,
        password: String
    ): String? {
        var outer: SSLSocket? = null
        var inner: SSLSocket? = null
        return try {
            outer = createTlsSocket(proxy.host, proxy.port, proxySni, verifyHostname = proxySni != null)
            outer.startHandshake()
            val auth = if (username.isNotEmpty()) {
                val token = Base64.getEncoder().encodeToString(
                    "$username:$password".toByteArray(StandardCharsets.UTF_8)
                )
                "Proxy-Authorization: Basic $token\r\n"
            } else ""
            outer.outputStream.write(("CONNECT www.gstatic.com:443 HTTP/1.1\r\n" +
                "Host: www.gstatic.com:443\r\n" + auth +
                "Proxy-Connection: Keep-Alive\r\n\r\n").toByteArray(StandardCharsets.US_ASCII))
            outer.outputStream.flush()
            val connectLine = readHeader(outer).lineSequence().firstOrNull().orEmpty()
            if (!Regex("^HTTP/\\d(?:\\.\\d)?\\s+200(?:\\s|$)").containsMatchIn(connectLine)) {
                return "CONNECT ناموفق"
            }
            inner = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(outer, "www.gstatic.com", 443, true) as SSLSocket
            inner.soTimeout = 4500
            inner.startHandshake()
            inner.outputStream.write(("GET /generate_204 HTTP/1.1\r\n" +
                "Host: www.gstatic.com\r\nConnection: close\r\n\r\n")
                .toByteArray(StandardCharsets.US_ASCII))
            inner.outputStream.flush()
            val status = readHeader(inner).lineSequence().firstOrNull().orEmpty()
            if (Regex("^HTTP/\\d(?:\\.\\d)?\\s+204(?:\\s|$)").containsMatchIn(status)) "204"
            else status.substringAfter(' ', "نامشخص").take(30)
        } catch (_: Exception) {
            null
        } finally {
            try { inner?.close() } catch (_: Exception) {}
            try { outer?.close() } catch (_: Exception) {}
        }
    }

    private fun testHttpsProxy(
        host: String,
        port: Int,
        sni: String?,
        username: String,
        password: String,
        verifyHostname: Boolean
    ): Boolean {
        var tls: SSLSocket? = null
        return try {
            tls = createTlsSocket(host, port, sni, verifyHostname)
            tls.startHandshake()
            val auth = if (username.isNotEmpty()) {
                val token = Base64.getEncoder().encodeToString(
                    "$username:$password".toByteArray(StandardCharsets.UTF_8)
                )
                "Proxy-Authorization: Basic $token\r\n"
            } else ""
            val request = "CONNECT example.com:443 HTTP/1.1\r\n" +
                "Host: example.com:443\r\n" + auth +
                "Proxy-Connection: Keep-Alive\r\n\r\n"
            tls.outputStream.write(request.toByteArray(StandardCharsets.US_ASCII))
            tls.outputStream.flush()
            val response = readHeader(tls)
            val statusLine = response.lineSequence().firstOrNull().orEmpty()
            Regex("^HTTP/\\d(?:\\.\\d)?\\s+200(?:\\s|$)").containsMatchIn(statusLine)
        } catch (_: Exception) {
            false
        } finally {
            try { tls?.close() } catch (_: Exception) {}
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
        cancelled.set(true)
        synchronized(futures) { futures.forEach { it.cancel(true) } }
        executor.shutdownNow()
        super.onDestroy()
    }
}
