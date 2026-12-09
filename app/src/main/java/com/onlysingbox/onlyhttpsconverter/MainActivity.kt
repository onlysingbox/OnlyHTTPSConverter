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
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.*

class MainActivity : Activity() {
    private val pool = Executors.newFixedThreadPool(12)
    private val cancelled = AtomicBoolean(false)
    private val jobs = mutableListOf<Future<*>>()
    private val found = ConcurrentHashMap<String, ResultProxy>()
    @Volatile private var running = false
    private lateinit var input: EditText
    private lateinit var status: TextView
    private lateinit var rows: LinearLayout
    private lateinit var start: Button
    private lateinit var stop: Button

    data class Proxy(val host: String, val port: Int)
    data class ResultProxy(val host: String, val port: Int, val type: String, val ping: Long)

    override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); makeUi() }

    private fun makeUi() {
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(d(14), d(14), d(14), d(14)); setBackgroundColor(Color.rgb(241,245,251)) }
        val outer = ScrollView(this).apply { isFillViewport = true }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(TextView(this).apply { text = "Only Proxy Checker"; textSize = 23f; typeface = Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(25,48,82)) }, lp())
        body.addView(TextView(this).apply { text = "تست واقعی HTTP، HTTPS و پشتیبانی SSL"; textSize = 13f; setTextColor(Color.rgb(82,98,122)); setPadding(0,d(4),0,d(12)) }, lp())
        input = EditText(this).apply {
            hint = "هر خط یک پروکسی\nIP:PORT یا http://IP:PORT یا https://IP:PORT"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            gravity = Gravity.TOP or Gravity.START; minLines = 4; maxLines = 7; textSize = 13f
            setPadding(d(12),d(10),d(12),d(10)); background = bg(Color.WHITE, Color.rgb(204,216,233))
        }
        var normalizingInput = false
        input.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                if (normalizingInput || s == null) return
                val raw = s.toString()
                if (raw.any { it == ' ' || it == '\\t' || it == '\\r' || it == ',' || it == ';' }) {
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
        body.addView(input, LinearLayout.LayoutParams(-1,d(132)).apply { bottomMargin=d(9) })
        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        start = btn("شروع تست", Color.rgb(37,99,235)) { begin() }
        stop = btn("توقف", Color.rgb(220,65,75)) { halt() }.apply { isEnabled=false }
        val clear = btn("پاک کردن همه", Color.rgb(71,85,105)) { if(running) halt(); cancelled.set(true); input.text.clear(); found.clear(); drawRows(); status.text="ورودی و همه نتایج پاک شدند" }
        actions.addView(start, LinearLayout.LayoutParams(0,d(46),1f).apply { marginEnd=d(4) })
        actions.addView(stop, LinearLayout.LayoutParams(0,d(46),1f).apply { marginStart=d(4); marginEnd=d(4) })
        actions.addView(clear, LinearLayout.LayoutParams(0,d(46),1f).apply { marginStart=d(4) })
        body.addView(actions, lp().apply { bottomMargin=d(10) })
        status = TextView(this).apply { text="آماده بررسی"; textSize=12f; setTextColor(Color.rgb(36,55,82)); setPadding(d(11),d(10),d(11),d(10)); background=bg(Color.WHITE,Color.rgb(220,228,239)) }
        body.addView(status, lp().apply { bottomMargin=d(10) })
        val card = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(d(8),d(8),d(8),d(8)); background=bg(Color.WHITE,Color.rgb(207,218,234)) }
        val header = LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL; gravity=Gravity.CENTER_VERTICAL }
        cell(header,"IP",2.2f,true); cell(header,"Port",1f,true); cell(header,"Type",1.5f,true); cell(header,"Ping",1f,true); cell(header,"کپی",0.8f,true)
        card.addView(header,lp())
        card.addView(View(this).apply { setBackgroundColor(Color.rgb(221,229,240)) },LinearLayout.LayoutParams(-1,d(1)))
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled=true; overScrollMode=View.OVER_SCROLL_IF_CONTENT_SCROLLS }
        rows = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL }
        scroll.addView(rows,LinearLayout.LayoutParams(-1,-2))
        card.addView(scroll,LinearLayout.LayoutParams(-1,d(390)))
        body.addView(card,lp())
        body.addView(TextView(this).apply { text="فقط پروکسی‌هایی نمایش داده می‌شوند که عبور ترافیک واقعی از آن‌ها تأیید شود."; textSize=11f; setTextColor(Color.rgb(92,107,128)); setPadding(d(3),d(9),d(3),d(5)) },lp())
        outer.addView(body); page.addView(outer,LinearLayout.LayoutParams(-1,0,1f)); setContentView(page); drawRows()
    }

    private fun begin() {
        if(running) return
        val normalized = normalizeInput(input.text.toString())
        if (input.text.toString() != normalized) {
            input.setText(normalized)
            input.setSelection(input.text.length)
        }
        val parsed = parse(normalized)
        if(parsed.first.isEmpty()) { Toast.makeText(this,"IP:PORT معتبر وارد کن",Toast.LENGTH_SHORT).show(); return }
        found.clear(); drawRows(); cancelled.set(false); synchronized(jobs){jobs.clear()}
        running=true; start.isEnabled=false; stop.isEnabled=true
        val list=parsed.first; val done=AtomicInteger(0); val count=AtomicInteger(0)
        status.text="شروع تست "+list.size+" سرور... | همزمان: ۱۲"
        list.forEach { p ->
            val job=pool.submit {
                try {
                    if(!cancelled.get()) {
                        val r=check(p)
                        if(r!=null && !cancelled.get()) { found[p.host+":"+p.port]=r; count.incrementAndGet() }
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
        if(!running)return
        cancelled.set(true); running=false
        synchronized(jobs){jobs.forEach{it.cancel(true)};jobs.clear()}
        start.isEnabled=true; stop.isEnabled=false
        status.text="اسکن متوقف شد. نتایج تأییدشده حفظ شدند."
    }

    private fun finishScan() { if(!running)return; running=false; start.isEnabled=true; stop.isEnabled=false; status.text="پایان تست | سرور سالم: "+found.size+" | مرتب‌شده بر اساس کمترین پینگ"; drawRows() }

    private fun normalizeInput(raw:String):String =
        raw.split(Regex("[\\s,;]+")).map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\\n")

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

    private fun check(p:Proxy):ResultProxy? {
        testTlsProxy(p)?.let{return ResultProxy(p.host,p.port,"HTTPS",it)}
        testConnectSsl(p)?.let{return ResultProxy(p.host,p.port,"HTTP+SSL",it)}
        testPlain(p)?.let{return ResultProxy(p.host,p.port,"HTTP",it)}
        return null
    }

    private fun testTlsProxy(p:Proxy):Long? {
        var outer:SSLSocket?=null; var inner:SSLSocket?=null
        return try {
            val t=System.nanoTime(); val raw=Socket(); raw.connect(InetSocketAddress(p.host,p.port),4000); raw.soTimeout=5000
            outer=looseFactory().createSocket(raw,p.host,p.port,true) as SSLSocket; outer.soTimeout=5000; outer.startHandshake()
            if(!connect(outer))return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(outer,"www.gstatic.com",443,true) as SSLSocket
            inner.soTimeout=5000; inner.startHandshake()
            if(!get204(inner))null else ms(t)
        } catch(_:Exception){null} finally {try{inner?.close()}catch(_:Exception){};try{outer?.close()}catch(_:Exception){}}
    }

    private fun testConnectSsl(p:Proxy):Long? {
        var raw:Socket?=null; var inner:SSLSocket?=null
        return try {
            val t=System.nanoTime(); raw=Socket(); raw.connect(InetSocketAddress(p.host,p.port),4000); raw.soTimeout=5000
            if(!connect(raw))return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw,"www.gstatic.com",443,true) as SSLSocket
            inner.soTimeout=5000; inner.startHandshake()
            if(!get204(inner))null else ms(t)
        } catch(_:Exception){null} finally {try{inner?.close()}catch(_:Exception){};try{raw?.close()}catch(_:Exception){}}
    }

    private fun testPlain(p:Proxy):Long? {
        var s:Socket?=null
        return try {
            val t=System.nanoTime(); s=Socket(); s.connect(InetSocketAddress(p.host,p.port),4000); s.soTimeout=5000
            s.getOutputStream().write(("GET http://www.gstatic.com/generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: OnlyProxyChecker/1.1.9\r\nConnection: close\r\n\r\n").toByteArray(StandardCharsets.US_ASCII))
            s.getOutputStream().flush()
            val line=header(s).lineSequence().firstOrNull().orEmpty()
            if(Regex("^HTTP/\\d(?:\\.\\d)?\\s+(?:2\\d\\d|3\\d\\d)(?:\\s|$)").containsMatchIn(line))ms(t) else null
        } catch(_:Exception){null} finally {try{s?.close()}catch(_:Exception){}}
    }

    private fun connect(s:Socket):Boolean {
        s.getOutputStream().write("CONNECT www.gstatic.com:443 HTTP/1.1\r\nHost: www.gstatic.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
        s.getOutputStream().flush()
        return Regex("^HTTP/\\d(?:\\.\\d)?\\s+200(?:\\s|$)").containsMatchIn(header(s).lineSequence().firstOrNull().orEmpty())
    }

    private fun get204(s:Socket):Boolean {
        s.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: OnlyProxyChecker/1.1.9\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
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
        val list=found.values.sortedBy{it.ping}
        if(list.isEmpty()){rows.addView(TextView(this).apply{text="هنوز پروکسی سالمی پیدا نشده است";textSize=12f;gravity=Gravity.CENTER;setTextColor(Color.rgb(120,132,150));setPadding(d(8),d(24),d(8),d(24))},lp());return}
        list.forEachIndexed { i,r ->
            val line=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL;if(i%2==0)setBackgroundColor(Color.rgb(246,249,253))}
            cell(line,r.host,2.2f,false);cell(line,r.port.toString(),1f,false);cell(line,r.type,1.5f,false);cell(line,r.ping.toString(),1f,false)
            line.addView(TextView(this).apply{
                text="کپی";textSize=10f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD;setTextColor(Color.rgb(37,99,235))
                setOnClickListener{val cb=getSystemService(CLIPBOARD_SERVICE) as ClipboardManager;cb.setPrimaryClip(ClipData.newPlainText("proxy",r.host+":"+r.port));Toast.makeText(this@MainActivity,"IP:PORT کپی شد",Toast.LENGTH_SHORT).show()}
            },LinearLayout.LayoutParams(0,d(34),0.8f))
            rows.addView(line,lp());rows.addView(View(this).apply{setBackgroundColor(Color.rgb(232,237,245))},LinearLayout.LayoutParams(-1,d(1)))
        }
    }

    private fun cell(parent:LinearLayout,value:String,weight:Float,head:Boolean){
        parent.addView(TextView(this).apply{text=value;textSize=10.5f;gravity=Gravity.CENTER;setTextColor(if(head)Color.rgb(57,75,103) else Color.rgb(35,51,76));if(head)typeface=Typeface.DEFAULT_BOLD;maxLines=1;isSingleLine=true},LinearLayout.LayoutParams(0,d(34),weight))
    }
    private fun btn(label:String,color:Int,action:()->Unit)=Button(this).apply{text=label;textSize=11f;isAllCaps=false;setTextColor(Color.WHITE);backgroundTintList=android.content.res.ColorStateList.valueOf(color);setOnClickListener{action()}}
    private fun bg(fill:Int,stroke:Int)=GradientDrawable().apply{setColor(fill);cornerRadius=d(12).toFloat();setStroke(d(1),stroke)}
    private fun lp()=LinearLayout.LayoutParams(-1,-2)
    private fun d(v:Int)=(v*resources.displayMetrics.density).toInt()
    override fun onDestroy(){cancelled.set(true);synchronized(jobs){jobs.forEach{it.cancel(true)}};pool.shutdownNow();super.onDestroy()}
}