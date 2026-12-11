package com.onlysingbox.onlyhttpsconverter

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.*
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.*

class MainActivity : Activity() {
    private val pool = Executors.newFixedThreadPool(8)
    private val probePool = Executors.newFixedThreadPool(24)
    private val cancelled = AtomicBoolean(false)
    private val jobs = mutableListOf<Future<*>>()
    private val found = ConcurrentHashMap<String, ResultProxy>()
    private val sniFound = ConcurrentHashMap<String, SniResult>()
    @Volatile private var running = false
    @Volatile private var sniRunning = false
    private lateinit var input: EditText
    private lateinit var status: TextView
    private lateinit var rows: LinearLayout
    private lateinit var sniRows: LinearLayout
    private lateinit var start: Button
    private lateinit var stop: Button
    private lateinit var findSni: Button

    data class Proxy(val host: String, val port: Int)
    data class ResultProxy(val host: String, val port: Int, val type: String, val ping: Long, val sni: String? = null, val speed: Double = 0.0)
    data class SniResult(val host:String,val port:Int,val type:String,val sni:String,val newPort:Int?,val ping:Long,val speed:Double)

    override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); makeUi() }

    private fun makeUi() {
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(d(14), d(14), d(14), d(14)); setBackgroundColor(Color.rgb(239,244,250)) }
        val outer = ScrollView(this).apply { isFillViewport = true }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(TextView(this).apply { text = "Only Proxy Checker"; textSize = 23f; typeface = Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(25,48,82)) }, lp())
        body.addView(TextView(this).apply { text = "تست واقعی HTTP، HTTPS و شناسایی SNI"; textSize = 13f; setTextColor(Color.rgb(82,98,122)); setPadding(0,d(4),0,d(10)) }, lp())

        val inputCard = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(d(9),d(8),d(9),d(9)); background = bg(Color.rgb(226,240,255),Color.rgb(104,165,225)) }
        inputCard.addView(TextView(this).apply { text="ورودی سرورها"; textSize=12f; typeface=Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(30,83,139)); setPadding(d(3),0,d(3),d(6)) },lp())
        input = EditText(this).apply {
            hint = "هر خط یک پروکسی\nIP:PORT یا http://IP:PORT یا https://IP:PORT"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            gravity = Gravity.TOP or Gravity.START; minLines = 4; maxLines = 7; textSize = 13f
            setPadding(d(12),d(10),d(12),d(10)); background = bg(Color.WHITE, Color.rgb(168,199,229))
        }
        var normalizingInput = false
        input.setOnTouchListener { v, event ->
            when (event.action) {
                android.view.MotionEvent.ACTION_DOWN,
                android.view.MotionEvent.ACTION_MOVE -> v.parent?.requestDisallowInterceptTouchEvent(true)
                android.view.MotionEvent.ACTION_UP,
                android.view.MotionEvent.ACTION_CANCEL -> v.parent?.requestDisallowInterceptTouchEvent(false)
            }
            false
        }
        input.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                if (normalizingInput || s == null) return
                val raw = s.toString()
                if (raw.any { it.isWhitespace() || it == ',' || it == ';' }) {
                    val normalized = normalizeInput(raw)
                    if (normalized != raw) {
                        normalizingInput = true
                        input.setText(normalized)
                        input.setSelection(input.text.length)
                        normalizingInput = false
                    }
                }
            }
        })
        inputCard.addView(input,LinearLayout.LayoutParams(-1,d(132)))
        body.addView(inputCard,lp().apply{bottomMargin=d(9)})

        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        start = btn("شروع تست", Color.rgb(37,99,235)) { begin() }
        stop = btn("توقف", Color.rgb(234,126,35)) { halt() }.apply { isEnabled=false }
        val clear = btn("پاک کردن", Color.rgb(204,55,75)) { clearAll() }
        actions.addView(start, LinearLayout.LayoutParams(0,d(46),1f).apply { marginEnd=d(4) })
        actions.addView(stop, LinearLayout.LayoutParams(0,d(46),1f).apply { marginStart=d(4); marginEnd=d(4) })
        actions.addView(clear, LinearLayout.LayoutParams(0,d(46),1f).apply { marginStart=d(4) })
        body.addView(actions,lp().apply { bottomMargin=d(9) })

        status = TextView(this).apply { text="آماده بررسی"; textSize=12f; setTextColor(Color.rgb(120,76,20)); setPadding(d(11),d(10),d(11),d(10)); background=bg(Color.rgb(255,246,220),Color.rgb(238,193,104)) }
        body.addView(status, lp().apply { bottomMargin=d(9) })

        val outputCard = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(d(8),d(8),d(8),d(8)); background=bg(Color.rgb(229,249,240),Color.rgb(104,190,145)) }
        val outputTitle=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL}
        outputTitle.addView(TextView(this).apply { text="نتایج تست"; textSize=12f; typeface=Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(25,112,75)); setPadding(d(3),0,d(3),d(6)) },LinearLayout.LayoutParams(0,-2,1f))
        outputTitle.addView(TextView(this).apply { text="کپی همه IP:PORT"; textSize=10f; typeface=Typeface.DEFAULT_BOLD; gravity=Gravity.CENTER; setTextColor(Color.WHITE); setPadding(d(10),d(6),d(10),d(6)); background=bg(Color.rgb(34,139,94),Color.rgb(24,112,75)); setOnClickListener {
            val all=found.values.sortedBy{it.ping}.joinToString("\n"){it.host+":"+it.port}
            if(all.isBlank()) Toast.makeText(this@MainActivity,"هنوز خروجی‌ای برای کپی وجود ندارد",Toast.LENGTH_SHORT).show() else copyText(all)
        } },LinearLayout.LayoutParams(-2,d(32)))
        outputCard.addView(outputTitle,lp().apply{bottomMargin=d(5)})
        val header = LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL; gravity=Gravity.CENTER_VERTICAL }
        cell(header,"IP",2.0f,true); cell(header,"Port",1.0f,true); cell(header,"Type",1.5f,true); cell(header,"Ping",1.0f,true); cell(header,"کپی",0.8f,true)
        outputCard.addView(header,lp())
        outputCard.addView(View(this).apply { setBackgroundColor(Color.rgb(194,225,208)) },LinearLayout.LayoutParams(-1,d(1)))
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled=true; overScrollMode=View.OVER_SCROLL_IF_CONTENT_SCROLLS }
        enableIndependentScroll(scroll)
        rows = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL }
        scroll.addView(rows,LinearLayout.LayoutParams(-1,-2))
        outputCard.addView(scroll,LinearLayout.LayoutParams(-1,d(132)))
        body.addView(outputCard,lp())
        findSni = btn("پیدا کردن SNI", Color.rgb(126,72,190)) { beginSniSearch() }.apply { isEnabled=false }
        body.addView(findSni,lp().apply { topMargin=d(9); bottomMargin=d(7) })
        val sniCard = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(d(8),d(8),d(8),d(8)); background=bg(Color.rgb(243,235,255),Color.rgb(166,128,220)) }
        sniCard.addView(TextView(this).apply { text="نتایج SNI"; textSize=12f; typeface=Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(99,54,151)); setPadding(d(3),0,d(3),d(6)) },lp())
        val sniHeader=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL}
        cell(sniHeader,"IP",1.6f,true);cell(sniHeader,"Port",0.75f,true);cell(sniHeader,"Type",0.9f,true);cell(sniHeader,"SNI",1.7f,true);cell(sniHeader,"Port New",0.9f,true);cell(sniHeader,"کپی SNI",0.7f,true)
        sniCard.addView(sniHeader,lp());sniCard.addView(View(this).apply{setBackgroundColor(Color.rgb(218,199,241))},LinearLayout.LayoutParams(-1,d(1)))
        val sniScroll=ScrollView(this).apply{isVerticalScrollBarEnabled=true;overScrollMode=View.OVER_SCROLL_IF_CONTENT_SCROLLS}
        enableIndependentScroll(sniScroll)
        sniRows=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL};sniScroll.addView(sniRows,LinearLayout.LayoutParams(-1,-2))
        sniCard.addView(sniScroll,LinearLayout.LayoutParams(-1,d(132)))
        body.addView(sniCard,lp().apply{topMargin=d(8)})
        body.addView(TextView(this).apply { text="SNIهای ایرانی در اولویت هستند؛ چند دامنه خارجی فقط جایگزین‌اند. هر نتیجه باید روی همان پروکسی تست واقعی را بگذراند. HTTP معمولی بررسی نمی‌شود؛ حداکثر دو SNI برتر برای هر IP نمایش داده می‌شود."; textSize=10.5f; setTextColor(Color.rgb(91,107,126)); setPadding(d(3),d(5),d(3),d(5)) },lp())

        outer.addView(body); page.addView(outer,LinearLayout.LayoutParams(-1,0,1f)); setContentView(page); drawRows()
    }

    private fun clearAll() {
        cancelled.set(true)
        synchronized(jobs){jobs.forEach{it.cancel(true)};jobs.clear()}
        running=false; sniRunning=false
        if(::start.isInitialized)start.isEnabled=true
        if(::stop.isInitialized)stop.isEnabled=false
        if(::findSni.isInitialized)findSni.isEnabled=false
        input.text.clear(); found.clear(); sniFound.clear(); drawRows()
        status.text="ورودی و همه نتایج پاک شدند"
    }

    private fun begin() {
        if(running || sniRunning) return
        val normalized = normalizeInput(input.text.toString())
        if (input.text.toString() != normalized) { input.setText(normalized); input.setSelection(input.text.length) }
        val parsed = parse(normalized)
        if(parsed.first.isEmpty()) { Toast.makeText(this,"IP:PORT معتبر وارد کن",Toast.LENGTH_SHORT).show(); return }
        found.clear(); sniFound.clear(); drawRows(); cancelled.set(false); synchronized(jobs){jobs.clear()}
        running=true; start.isEnabled=false; stop.isEnabled=true; findSni.isEnabled=false
        val list=parsed.first; val done=AtomicInteger(0); val count=AtomicInteger(0)
        status.text="شروع تست "+list.size+" سرور... | ۸ سرور همزمان، سه نوع اتصال موازی"
        list.forEach { p ->
            val job=pool.submit {
                try {
                    if(!cancelled.get()) {
                        val results=checkAll(p)
                        if(!cancelled.get()) results.forEach { r ->
                            found[p.host+":"+p.port+":"+r.type]=r
                            count.incrementAndGet()
                        }
                    }
                } finally {
                    val n=done.incrementAndGet()
                    runOnUiThread {
                        if(running) {
                            drawRows()
                            status.text="بررسی: "+n+" / "+list.size+"    |    سالم: "+count.get()+"    |    ورودی نامعتبر: "+parsed.second
                            if(n==list.size) finishScan()
                        }
                    }
                }
            }
            synchronized(jobs){jobs.add(job)}
        }
    }

    private fun halt() {
        if(!running && !sniRunning)return
        cancelled.set(true); running=false; sniRunning=false
        synchronized(jobs){jobs.forEach{it.cancel(true)};jobs.clear()}
        start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=found.values.any{it.type=="HTTPS" || it.type=="HTTP+SSL"}
        status.text="بررسی متوقف شد. نتایج تأییدشده حفظ شدند."
    }

    private fun finishScan() {
        if(!running)return
        running=false; start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=found.values.any{it.type=="HTTPS" || it.type=="HTTP+SSL"}
        status.text="پایان تست | سرور سالم: "+found.size+" | مرتب‌شده بر اساس کمترین زمان پاسخ"
        drawRows()
    }

    private fun normalizeInput(raw:String):String = raw.split(Regex("[\\s,;]+")).map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n")

    private fun parse(raw:String):Pair<List<Proxy>,Int> {
        val map=linkedMapOf<String,Proxy>(); var bad=0
        raw.lines().forEach { original ->
            var s=original.trim()
            if(s.isBlank() || s.startsWith("#"))return@forEach
            if(s.startsWith("http://"))s=s.removePrefix("http://")
            if(s.startsWith("https://"))s=s.removePrefix("https://")
            s=s.substringBefore('/')
            val a=s.split(":")
            if(a.size!=2){bad++;return@forEach}
            val h=a[0].trim(); val p=a[1].trim().toIntOrNull()
            if(h.isBlank() || !h.matches(Regex("(?i)[a-z0-9.-]+")) || p==null || p !in 1..65535) bad++
            else map[h+":"+p]=Proxy(h,p)
        }
        return Pair(map.values.toList(),bad)
    }

    private fun checkAll(p:Proxy):List<ResultProxy> {
        if (cancelled.get()) return emptyList()
        val https = probePool.submit<Long?> { testTlsProxy(p,null) }
        val httpSsl = probePool.submit<Long?> { testConnectSsl(p) }
        val http = probePool.submit<Long?> { testPlain(p) }
        val results=mutableListOf<ResultProxy>()
        try {
            val httpsPing = try { https.get(10, TimeUnit.SECONDS) } catch (_:Exception) { https.cancel(true); null }
            if (httpsPing != null) results.add(ResultProxy(p.host,p.port,"HTTPS",httpsPing))
            val httpSslPing = try { httpSsl.get(10, TimeUnit.SECONDS) } catch (_:Exception) { httpSsl.cancel(true); null }
            if (httpSslPing != null) results.add(ResultProxy(p.host,p.port,"HTTP+SSL",httpSslPing))
            val httpPing = try { http.get(10, TimeUnit.SECONDS) } catch (_:Exception) { http.cancel(true); null }
            if (httpPing != null) results.add(ResultProxy(p.host,p.port,"HTTP",httpPing))
            return results
        } finally {
            if (cancelled.get()) { https.cancel(true); httpSsl.cancel(true); http.cancel(true) }
        }
    }

    private fun testTlsProxy(p:Proxy,sni:String?):Long? {
        var outer:SSLSocket?=null; var inner:SSLSocket?=null
        return try {
            val t=System.nanoTime(); val raw=Socket(); raw.connect(InetSocketAddress(p.host,p.port),3500); raw.soTimeout=5500
            outer=looseFactory().createSocket(raw,p.host,p.port,true) as SSLSocket
            outer.soTimeout=5500
            if(!sni.isNullOrBlank()) {
                val params=outer.sslParameters
                params.serverNames=listOf(SNIHostName(sni))
                outer.sslParameters=params
            }
            outer.startHandshake()
            if(!connect(outer))return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(outer,"www.gstatic.com",443,true) as SSLSocket
            inner.soTimeout=5500; inner.startHandshake()
            if(!get204(inner))null else ms(t)
        } catch(_:Exception){null} finally {try{inner?.close()}catch(_:Exception){};try{outer?.close()}catch(_:Exception){}}
    }

    private fun testConnectSsl(p:Proxy):Long? {
        var raw:Socket?=null; var inner:SSLSocket?=null
        return try {
            val t=System.nanoTime(); raw=Socket(); raw.connect(InetSocketAddress(p.host,p.port),3500); raw.soTimeout=5500
            if(!connect(raw))return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw,"www.gstatic.com",443,true) as SSLSocket
            inner.soTimeout=5500; inner.startHandshake()
            if(!get204(inner))null else ms(t)
        } catch(_:Exception){null} finally {try{inner?.close()}catch(_:Exception){};try{raw?.close()}catch(_:Exception){}}
    }

    private fun testPlain(p:Proxy):Long? {
        var s:Socket?=null
        return try {
            val t=System.nanoTime(); s=Socket(); s.connect(InetSocketAddress(p.host,p.port),3500); s.soTimeout=5500
            s.getOutputStream().write(("GET http://www.gstatic.com/generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: OnlyProxyChecker/1.3.2\r\nConnection: close\r\n\r\n").toByteArray(StandardCharsets.US_ASCII))
            s.getOutputStream().flush()
            val line=header(s).lineSequence().firstOrNull().orEmpty()
            if(Regex("^HTTP/\\d(?:\\.\\d)?\\s+(?:2\\d\\d|3\\d\\d)(?:\\s|$)").containsMatchIn(line))ms(t) else null
        } catch(_:Exception){null} finally {try{s?.close()}catch(_:Exception){}}
    }

    private fun beginSniSearch() {
        if(running || sniRunning)return
        val targets=found.values.filter{it.type=="HTTPS" || it.type=="HTTP+SSL"}.sortedBy{it.ping}
        if(targets.isEmpty()) {
            Toast.makeText(this,"ابتدا باید سرور HTTPS یا HTTP+SSL سالم پیدا شود",Toast.LENGTH_LONG).show()
            return
        }
        cancelled.set(false); sniFound.clear(); sniRunning=true; findSni.isEnabled=false; start.isEnabled=false; stop.isEnabled=true
        val groups=targets.groupBy{it.host}.entries.toList()
        val done=AtomicInteger(0); val total=groups.size
        status.text="جست‌وجوی سریع SNI برای "+total+" IP..."
        groups.forEach { group ->
            val job=pool.submit {
                try {
                    if(!cancelled.get()) {
                        val host=group.key
                        val candidates=discoverSniCandidates(host)
                        val tested=mutableListOf<SniResult>()
                        group.value.forEach { base ->
                            if(!cancelled.get()) {
                                val endpoint=Proxy(host,base.port)
                                val direct=if(base.type=="HTTP+SSL") {
                                    testCandidateBatch(candidates) { domain -> testSniHttpSsl(endpoint,domain) }
                                } else {
                                    testCandidateBatch(candidates) { domain -> testSni(endpoint,domain) }
                                }
                                direct.forEach { item ->
                                    tested.add(SniResult(host,base.port,base.type,item.first,null,item.second.first,item.second.second))
                                }

                                // HTTP+SSL is a plain HTTP proxy carrying CONNECT+TLS to the destination.
                                // Search a separate TLS-wrapped proxy port as an optional extra, without
                                // making successful SNI detection depend on finding that extra port.
                                if(base.type=="HTTP+SSL" && !cancelled.get()) {
                                    val tlsEndpoint=findHttpsPort(base,candidates.take(6))
                                    if(tlsEndpoint!=null && !cancelled.get()) {
                                        val viaTls=testCandidateBatch(candidates.take(14)) { domain -> testSni(tlsEndpoint.first,domain) }
                                        viaTls.forEach { item ->
                                            tested.add(SniResult(host,base.port,base.type,item.first,tlsEndpoint.first.port,item.second.first,item.second.second))
                                        }
                                    }
                                }
                            }
                        }
                        tested.sortedWith(compareByDescending<SniResult>{it.speed}.thenBy{it.ping})
                            .distinctBy{it.host+":"+it.port+":"+it.sni}
                            .take(2).forEach { r -> sniFound[r.host+":"+r.port+":"+r.sni]=r }
                    }
                } catch (_:Exception) {
                    // One problematic proxy must never prevent the remaining IPs from completing.
                } finally {
                    val n=done.incrementAndGet()
                    runOnUiThread {
                        if(sniRunning) {
                            drawRows()
                            status.text="بررسی SNI: " + n + " / " + total + " IP | SNI تأییدشده: " + sniFound.size
                            if(n>=total) finishSni()
                        }
                    }
                }
            }
            synchronized(jobs){jobs.add(job)}
        }
    }

    private fun testCandidateBatch(
        candidates:List<String>,
        tester:(String)->Pair<Long,Double>?
    ):List<Pair<String,Pair<Long,Double>>> {
        if(candidates.isEmpty() || cancelled.get()) return emptyList()
        val completion=ExecutorCompletionService<Pair<String,Pair<Long,Double>?>>(probePool)
        val futures=mutableListOf<Future<Pair<String,Pair<Long,Double>?>>>()
        candidates.distinct().forEach { domain ->
            futures.add(completion.submit(Callable {
                domain to if(cancelled.get()) null else tester(domain)
            }))
        }
        val results=mutableListOf<Pair<String,Pair<Long,Double>>>()
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(9)
        var received=0
        try {
            while(received<futures.size && !cancelled.get()) {
                val remaining=deadline-System.nanoTime()
                if(remaining<=0L) break
                val completed=completion.poll(remaining,TimeUnit.NANOSECONDS) ?: break
                received++
                try {
                    val result=completed.get()
                    if(result.second!=null) results.add(result.first to result.second!!)
                } catch(_:Exception) {}
            }
        } catch(_:InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            futures.forEach { if(!it.isDone) it.cancel(true) }
        }
        return results.sortedWith(compareByDescending<Pair<String,Pair<Long,Double>>>{it.second.second}.thenBy{it.second.first}).take(2)
    }

    private fun findHttpsPort(base:ResultProxy,candidates:List<String>):Pair<Proxy,Long>? {
        val ports=listOf(443,8443,2053,2083).filter{it!=base.port}
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(8)
        for(port in ports) {
            if(cancelled.get() || System.nanoTime()>=deadline)return null
            val p=Proxy(base.host,port)
            val plainSni=testTlsProxy(p,null)
            if(plainSni!=null)return Pair(p,plainSni)
            for(domain in candidates.take(5)) {
                if(cancelled.get() || System.nanoTime()>=deadline)return null
                val withSni=testTlsProxy(p,domain)
                if(withSni!=null)return Pair(p,withSni)
            }
        }
        return null
    }

    private fun discoverSniCandidates(host:String):List<String> {
        // Iranian SNI candidates first. Avoid slow external reverse-IP lookups so every scan has a firm time limit.
        val iranian=listOf(
            "divar.ir","cafebazaar.ir","snapp.ir","balad.ir","neshan.org",
            "digikala.com","aparat.com","rubika.ir","eitaa.com","gap.im",
            "filimo.com","torob.com","zarinpal.com","sheypoor.com","varzesh3.com",
            "zoomit.ir","irna.ir","isna.ir","tabnak.ir","khabaronline.ir",
            "tamin.ir","shaparak.ir","enamad.ir","mci.ir","irancell.ir",
            "tci.ir","bama.com","jobinja.ir","tebyan.net","my.gov.ir"
        )
        return (iranian + listOf("www.google.com","www.cloudflare.com","www.microsoft.com")).distinct()
    }

    private fun testSni(p:Proxy,domain:String):Pair<Long,Double>? {
        var outer:SSLSocket?=null; var inner:SSLSocket?=null
        return try {
            val started=System.nanoTime()
            val raw=Socket(); raw.connect(InetSocketAddress(p.host,p.port),2500); raw.soTimeout=4500
            outer=looseFactory().createSocket(raw,p.host,p.port,true) as SSLSocket
            outer.soTimeout=4500
            val params=outer.sslParameters
            params.serverNames=listOf(SNIHostName(domain))
            outer.sslParameters=params
            outer.startHandshake()
            if(!connectTo(outer,"www.gstatic.com:443"))return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(outer,"www.gstatic.com",443,true) as SSLSocket
            inner.soTimeout=4500; inner.startHandshake()
            inner.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: OnlyHTTPSConverter/1.3.9\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            inner.getOutputStream().flush()
            val response=header(inner)
            if(!Regex("^HTTP/\\d(?:\\.\\d)?\\s+204(?:\\s|$)").containsMatchIn(response.lineSequence().firstOrNull().orEmpty()))return null
            val elapsed=((System.nanoTime()-started)/1_000_000).coerceAtLeast(1)
            Pair(elapsed,1000.0/elapsed.toDouble())
        } catch(_:Exception){null} finally {try{inner?.close()}catch(_:Exception){};try{outer?.close()}catch(_:Exception){}}
    }

    private fun testSniHttpSsl(p:Proxy,domain:String):Pair<Long,Double>? {
        var raw:Socket?=null; var tls:SSLSocket?=null
        return try {
            val started=System.nanoTime()
            raw=Socket()
            raw.connect(InetSocketAddress(p.host,p.port),2500)
            raw.soTimeout=4500
            if(!connectTo(raw,domain+":443"))return null
            // For HTTP+SSL the SNI belongs to the TLS connection inside the CONNECT tunnel,
            // not to an outer TLS layer around the proxy itself.
            tls=looseFactory().createSocket(raw,domain,443,true) as SSLSocket
            tls.soTimeout=4500
            val params=tls.sslParameters
            params.serverNames=listOf(SNIHostName(domain))
            tls.sslParameters=params
            tls.startHandshake()
            tls.getOutputStream().write(("GET / HTTP/1.1\r\nHost: "+domain+"\r\nUser-Agent: OnlyHTTPSConverter/1.3.9\r\nConnection: close\r\n\r\n").toByteArray(StandardCharsets.US_ASCII))
            tls.getOutputStream().flush()
            val response=header(tls)
            val line=response.lineSequence().firstOrNull().orEmpty()
            if(!Regex("^HTTP/\\d(?:\\.\\d)?\\s+(?:2\\d\\d|3\\d\\d)(?:\\s|$)").containsMatchIn(line))return null
            val elapsed=((System.nanoTime()-started)/1_000_000).coerceAtLeast(1)
            Pair(elapsed,1000.0/elapsed.toDouble())
        } catch(_:Exception){null} finally {try{tls?.close()}catch(_:Exception){};try{raw?.close()}catch(_:Exception){}}
    }

    private fun connectTo(s:Socket,destination:String):Boolean {
        s.getOutputStream().write(("CONNECT $destination HTTP/1.1\r\nHost: $destination\r\nProxy-Connection: Keep-Alive\r\n\r\n").toByteArray(StandardCharsets.US_ASCII))
        s.getOutputStream().flush()
        return Regex("^HTTP/\\d(?:\\.\\d)?\\s+200(?:\\s|$)").containsMatchIn(header(s).lineSequence().firstOrNull().orEmpty())
    }

    private fun finishSni() {
        if(!sniRunning)return
        sniRunning=false; start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=true
        // Remove extreme slow outliers relative to the median measured download speed.
        val speeds=sniFound.values.map { it.speed }.sorted()
        if(speeds.size>=5) {
            val median=if(speeds.size%2==0) (speeds[speeds.size/2-1]+speeds[speeds.size/2])/2.0 else speeds[speeds.size/2]
            val minimumSpeed=median*0.50
            sniFound.values.filter { it.speed<minimumSpeed }.forEach { slow ->
                sniFound.remove(slow.host+":"+slow.port+":"+slow.sni)
            }
        }
        status.text="پایان جست‌وجوی SNI | نتایج کند حذف شدند | تعداد نهایی: "+sniFound.size
        drawRows()
    }

    private fun connect(s:Socket):Boolean = connectTo(s,"www.gstatic.com:443")

    private fun get204(s:Socket):Boolean {
        s.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: OnlyHTTPSConverter/1.3.3\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
        s.getOutputStream().flush()
        return Regex("^HTTP/\\d(?:\\.\\d)?\\s+204(?:\\s|$)").containsMatchIn(header(s).lineSequence().firstOrNull().orEmpty())
    }

    private fun looseFactory():SSLSocketFactory {
        val trust=arrayOf<TrustManager>(object:X509TrustManager{
            override fun getAcceptedIssuers()=emptyArray<java.security.cert.X509Certificate>()
            override fun checkClientTrusted(c:Array<java.security.cert.X509Certificate>,a:String){}
            override fun checkServerTrusted(c:Array<java.security.cert.X509Certificate>,a:String){}
        })
        val ctx=SSLContext.getInstance("TLS");ctx.init(null,trust,java.security.SecureRandom());return ctx.socketFactory
    }

    private fun ms(t:Long)=((System.nanoTime()-t)/1_000_000).coerceAtLeast(1)
    private fun header(s:Socket):String {
        val out=ByteArrayOutputStream();val end=byteArrayOf(13,10,13,10);var m=0
        while(out.size()<16384){val b=s.getInputStream().read();if(b<0)break;out.write(b);if(b.toByte()==end[m]){m++;if(m==4)break}else m=if(b==13)1 else 0}
        return out.toString("US-ASCII")
    }

    private fun drawRows() {
        if(!::rows.isInitialized)return
        rows.removeAllViews()
        val list=found.values.sortedWith(compareBy<ResultProxy>{it.ping})
        if(list.isEmpty()) rows.addView(TextView(this).apply{text="هنوز پروکسی سالمی پیدا نشده است";textSize=12f;gravity=Gravity.CENTER;setTextColor(Color.rgb(100,125,112));setPadding(d(8),d(24),d(8),d(24))},lp())
        list.forEachIndexed { i,r ->
            val line=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL;if(i%2==0)setBackgroundColor(Color.rgb(243,251,246))}
            cell(line,r.host,2.0f,false);cell(line,r.port.toString(),1.0f,false);cell(line,r.type,1.5f,false);cell(line,r.ping.toString()+"ms",1.0f,false)
            line.addView(TextView(this).apply{text="کپی";textSize=10f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD;setTextColor(Color.rgb(37,99,235));setOnClickListener{copyText(r.host+":"+r.port)}},LinearLayout.LayoutParams(0,d(34),0.8f))
            rows.addView(line,lp());rows.addView(View(this).apply{setBackgroundColor(Color.rgb(216,237,224))},LinearLayout.LayoutParams(-1,d(1)))
        }
        if(::sniRows.isInitialized) {
            sniRows.removeAllViews()
            val sList=sniFound.values.sortedWith(compareByDescending<SniResult>{it.speed}.thenBy{it.ping})
            if(sList.isEmpty()) sniRows.addView(TextView(this).apply{text="هنوز SNI تأییدشده‌ای پیدا نشده است";textSize=12f;gravity=Gravity.CENTER;setTextColor(Color.rgb(112,91,137));setPadding(d(8),d(24),d(8),d(24))},lp())
            sList.forEachIndexed { i,r ->
                val line=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL;if(i%2==0)setBackgroundColor(Color.rgb(250,247,255))}
                cell(line,r.host,1.6f,false);cell(line,r.port.toString(),0.75f,false);cell(line,r.type,0.9f,false);cell(line,r.sni,1.7f,false);cell(line,r.newPort?.toString() ?: "-",0.9f,false)
                line.addView(TextView(this).apply{text="کپی";textSize=10f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD;setTextColor(Color.rgb(112,64,170));setOnClickListener{copyText(r.sni)}},LinearLayout.LayoutParams(0,d(34),0.7f))
                sniRows.addView(line,lp());sniRows.addView(View(this).apply{setBackgroundColor(Color.rgb(228,216,241))},LinearLayout.LayoutParams(-1,d(1)))
            }
        }
    }

    private fun enableIndependentScroll(scroll: ScrollView) {
        scroll.setOnTouchListener { v, event ->
            when (event.action) {
                android.view.MotionEvent.ACTION_DOWN,
                android.view.MotionEvent.ACTION_MOVE -> v.parent?.requestDisallowInterceptTouchEvent(true)
                android.view.MotionEvent.ACTION_UP,
                android.view.MotionEvent.ACTION_CANCEL -> v.parent?.requestDisallowInterceptTouchEvent(false)
            }
            false
        }
    }

    private fun copyText(value:String) {
        val cb=getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        cb.setPrimaryClip(ClipData.newPlainText("proxy",value))
        Toast.makeText(this,"نتیجه کپی شد",Toast.LENGTH_SHORT).show()
    }

    private fun cell(parent:LinearLayout,value:String,weight:Float,head:Boolean){
        parent.addView(TextView(this).apply{text=value;textSize=9.5f;gravity=Gravity.CENTER;setTextColor(if(head)Color.rgb(57,75,103) else Color.rgb(35,51,76));if(head)typeface=Typeface.DEFAULT_BOLD;maxLines=1;isSingleLine=true;ellipsize=android.text.TextUtils.TruncateAt.END},LinearLayout.LayoutParams(0,d(34),weight))
    }
    private fun btn(label:String,color:Int,action:()->Unit)=Button(this).apply{text=label;textSize=10.5f;isAllCaps=false;setTextColor(Color.WHITE);backgroundTintList=android.content.res.ColorStateList.valueOf(color);setOnClickListener{action()}}
    private fun bg(fill:Int,stroke:Int)=GradientDrawable().apply{setColor(fill);cornerRadius=d(12).toFloat();setStroke(d(1),stroke)}
    private fun lp()=LinearLayout.LayoutParams(-1,-2)
    private fun d(v:Int)=(v*resources.displayMetrics.density).toInt()
    override fun onDestroy(){cancelled.set(true);synchronized(jobs){jobs.forEach{it.cancel(true)}};pool.shutdownNow();probePool.shutdownNow();super.onDestroy()}
}