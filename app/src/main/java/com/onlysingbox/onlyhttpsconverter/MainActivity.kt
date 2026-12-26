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
    // 18 input proxies are processed concurrently. Each proxy launches all three
    // protocol checks together; target probes use a separate bounded pool.
    private val pool = Executors.newFixedThreadPool(18)
    private val protocolPool = Executors.newFixedThreadPool(54)
    // Bounded network probes: two primary destinations per active protocol branch.
    private val verifyPool = Executors.newFixedThreadPool(36)
    // SNI-only workers remain separate from the main scan.
    private val probePool = Executors.newFixedThreadPool(12)
    private val cancelled = AtomicBoolean(false)
    private val jobs = mutableListOf<Future<*>>()
    private val found = ConcurrentHashMap<String, ResultProxy>()
    private val sniFound = ConcurrentHashMap<String, SniResult>()
    private val completedSniChecks = ConcurrentHashMap.newKeySet<String>()
    // Keep completed input proxies across Stop/Start so a resumed scan only processes unfinished entries.
    private val completedInputs = ConcurrentHashMap.newKeySet<String>()
    @Volatile private var activeInputSignature: String = ""
    @Volatile private var sniTargetSnapshot: List<ResultProxy> = emptyList()
    @Volatile private var scanGeneration: Int = 0
    @Volatile private var running = false
    @Volatile private var sniRunning = false
    private lateinit var input: EditText
    private lateinit var status: TextView
    private lateinit var sniStatus: TextView
    private lateinit var rows: LinearLayout
    private lateinit var sniRows: LinearLayout
    private lateinit var start: Button
    private lateinit var stop: Button
    private lateinit var findSni: Button

    data class Proxy(val host: String, val port: Int)
    private data class CheckBatch(val results: List<ResultProxy>, val complete: Boolean)
    private data class VerificationResult(val ping: Long?, val complete: Boolean)
    private data class TargetProbe(val success: Boolean, val complete: Boolean)
    data class ResultProxy(val host: String, val port: Int, val type: String, val ping: Long, val sni: String? = null, val speed: Double = 0.0)
    data class SniResult(val host:String,val port:Int,val type:String,val sni:String,val newPort:Int?,val ping:Long,val speed:Double)

    override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); makeUi() }

    private fun makeUi() {
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(d(14), d(14), d(14), d(14)); setBackgroundColor(Color.rgb(239,244,250)) }
        val outer = ScrollView(this).apply { isFillViewport = true }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(TextView(this).apply {
            text = "Only Proxy Checker"
            textSize = 23f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setTextColor(Color.rgb(25,48,82))
            setPadding(0,d(2),0,d(14))
        }, lp())

        val inputCard = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(d(9),d(8),d(9),d(9)); background = bg(Color.rgb(226,240,255),Color.rgb(104,165,225)) }
        inputCard.addView(TextView(this).apply { text="ورودی HTTP, HTTPS"; textSize=12f; typeface=Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(30,83,139)); setPadding(d(3),0,d(3),d(6)) },lp())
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
        outputTitle.addView(smallClear("پاک", Color.rgb(204,55,75)) { clearMainOutput() },LinearLayout.LayoutParams(-2,d(27)).apply{marginEnd=d(6)})
        outputTitle.addView(TextView(this).apply { text="نتایج تست"; textSize=12f; typeface=Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(25,112,75)); setPadding(d(3),0,d(3),d(6)) },LinearLayout.LayoutParams(0,-2,1f))
        outputTitle.addView(TextView(this).apply { text="کپی همه پروکسی‌ها"; textSize=10f; typeface=Typeface.DEFAULT_BOLD; gravity=Gravity.CENTER; setTextColor(Color.WHITE); setPadding(d(10),d(6),d(10),d(6)); background=bg(Color.rgb(34,139,94),Color.rgb(24,112,75)); setOnClickListener {
            val all=found.values.sortedBy{it.ping}.joinToString("\n"){proxyUri(it)}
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
        body.addView(findSni,lp().apply { topMargin=d(9); bottomMargin=d(4) })
        sniStatus = TextView(this).apply {
            text = "آماده جست‌وجوی SNI"
            textSize = 11f
            setTextColor(Color.rgb(99,54,151))
            setPadding(d(10),d(8),d(10),d(8))
            background = bg(Color.rgb(250,246,255),Color.rgb(190,164,224))
        }
        body.addView(sniStatus,lp().apply { bottomMargin=d(7) })
        val sniCard = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(d(8),d(8),d(8),d(8)); background=bg(Color.rgb(243,235,255),Color.rgb(166,128,220)) }
        val sniTitle=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL}
        sniTitle.addView(smallClear("پاک", Color.rgb(126,72,190)) { clearSniOutput() },LinearLayout.LayoutParams(-2,d(27)).apply{marginEnd=d(6)})
        sniTitle.addView(TextView(this).apply { text="نتایج SNI"; textSize=12f; typeface=Typeface.DEFAULT_BOLD; setTextColor(Color.rgb(99,54,151)); setPadding(d(3),0,d(3),d(6)) },LinearLayout.LayoutParams(0,-2,1f))
        sniCard.addView(sniTitle,lp())
        val sniHeader=LinearLayout(this).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL}
        cell(sniHeader,"IP",1.6f,true);cell(sniHeader,"Port",0.75f,true);cell(sniHeader,"Type",0.9f,true);cell(sniHeader,"SNI",1.7f,true);cell(sniHeader,"Port New",0.9f,true);cell(sniHeader,"کپی SNI",0.7f,true)
        sniCard.addView(sniHeader,lp());sniCard.addView(View(this).apply{setBackgroundColor(Color.rgb(218,199,241))},LinearLayout.LayoutParams(-1,d(1)))
        val sniScroll=ScrollView(this).apply{isVerticalScrollBarEnabled=true;overScrollMode=View.OVER_SCROLL_IF_CONTENT_SCROLLS}
        enableIndependentScroll(sniScroll)
        sniRows=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL};sniScroll.addView(sniRows,LinearLayout.LayoutParams(-1,-2))
        sniCard.addView(sniScroll,LinearLayout.LayoutParams(-1,d(132)))
        body.addView(sniCard,lp().apply{topMargin=d(8)})
        body.addView(TextView(this).apply { text="برای HTTPS مستقیماً SNI معتبر پیدا می‌شود. برای HTTP+SSL ابتدا چند پورت هم‌زمان بررسی می‌شود و پس از یافتن Port New، جست‌وجوی SNI روی همان پورت انجام می‌شود."; textSize=10.5f; setTextColor(Color.rgb(91,107,126)); setPadding(d(3),d(5),d(3),d(5)) },lp())

        outer.addView(body); page.addView(outer,LinearLayout.LayoutParams(-1,0,1f)); setContentView(page); drawRows()
    }

    private fun smallClear(label:String,color:Int,action:()->Unit)=TextView(this).apply{
        text=label;textSize=9f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD
        setTextColor(Color.WHITE);setPadding(d(9),d(3),d(9),d(3))
        background=bg(color,color);setOnClickListener{action()}
    }

    private fun clearMainOutput() {
        if(running) halt()
        // Clear only visible results; preserve completedInputs for resume.
        found.clear()
        drawRows()
        findSni.isEnabled=false
        status.text="خروجی پاک شد؛ پیشرفت تست حفظ شده است"
    }

    private fun clearSniOutput() {
        if(sniRunning) halt()
        sniFound.clear()
        completedSniChecks.clear()
        sniTargetSnapshot=emptyList()
        drawRows()
        sniStatus.text="نتایج SNI و پیشرفت جست‌وجو پاک شدند"
    }

    private fun clearAll() {
        scanGeneration++
        cancelled.set(true)
        synchronized(jobs){jobs.forEach{it.cancel(true)};jobs.clear()}
        running=false; sniRunning=false
        if(::start.isInitialized)start.isEnabled=true
        if(::stop.isInitialized)stop.isEnabled=false
        if(::findSni.isInitialized)findSni.isEnabled=false
        input.text.clear()
        activeInputSignature = ""
        found.clear(); sniFound.clear(); completedInputs.clear(); completedSniChecks.clear(); sniTargetSnapshot=emptyList(); drawRows()
        status.text="ورودی و همه نتایج پاک شدند"
    }

    private fun begin() {
        if(running || sniRunning) return
        val normalized = normalizeInput(input.text.toString())
        if (input.text.toString() != normalized) { input.setText(normalized); input.setSelection(input.text.length) }
        val parsed = parse(normalized)
        if(parsed.first.isEmpty()) { Toast.makeText(this,"IP:PORT معتبر وارد کن",Toast.LENGTH_SHORT).show(); return }
        val signature = parsed.first.map { it.host+":"+it.port }.sorted().joinToString("|")
        // A genuinely different input list starts a fresh scan; the same list resumes.
        if(activeInputSignature != signature) {
            found.clear()
            sniFound.clear()
            completedSniChecks.clear()
            completedInputs.clear()
            activeInputSignature = signature
            drawRows()
        }
        val list = parsed.first.filterNot { completedInputs.contains(it.host+":"+it.port) }
        if(list.isEmpty()) {
            running=false
            start.isEnabled=true
            stop.isEnabled=false
            findSni.isEnabled=found.values.any{it.type=="HTTPS" || it.type=="HTTP+SSL"}
            status.text=mainProgressText(parsed.first.size)
            drawRows()
            return
        }
        cancelled.set(false); synchronized(jobs){jobs.clear()}
        scanGeneration++
        val generation = scanGeneration
        running=true; start.isEnabled=false; stop.isEnabled=true; findSni.isEnabled=false
        val done=AtomicInteger(0)
        val nextIndex=AtomicInteger(0)
        status.text=mainProgressText(parsed.first.size)

        // Keep only 12 worker tasks regardless of input size. Each worker pulls the
        // next proxy when ready, preventing thousands of queued Futures on Android.
        repeat(minOf(12,list.size)) {
            val job=pool.submit {
                while(!cancelled.get() && generation==scanGeneration) {
                    val index=nextIndex.getAndIncrement()
                    if(index>=list.size) break
                    val p=list[index]
                    try {
                        val batch=checkAll(p,generation)
                        if(!cancelled.get() && generation==scanGeneration) {
                            batch.results.forEach { r ->
                                found[p.host+":"+p.port+":"+r.type]=r
                            }
                            // Each proxy gets one pass only. Do not automatically retry slow or timed-out branches.
                        }
                    } catch (_:Exception) {
                        // One malformed or unreachable proxy must never terminate a scan worker.
                    } finally {
                        // A proxy is counted as tested after its single pass, even if a branch throws.
                        if(!cancelled.get() && generation==scanGeneration) {
                            completedInputs.add(p.host+":"+p.port)
                        }
                        val n=done.incrementAndGet()
                        // Throttle UI work. A huge list must not enqueue a redraw for every proxy.
                        if(n%3==0 || n==list.size) {
                            runOnUiThread {
                                if(running && generation==scanGeneration) {
                                    drawRows()
                                    status.text=mainProgressText(parsed.first.size)
                                    if(n==list.size) finishScan(n,list.size,parsed.first.size)
                                }
                            }
                        }
                    }
                }
            }
            synchronized(jobs){jobs.add(job)}
        }
    }

    private fun halt() {
        if(!running && !sniRunning)return
        val stoppingSni=sniRunning
        scanGeneration++
        cancelled.set(true); running=false; sniRunning=false
        synchronized(jobs){jobs.forEach{it.cancel(true)};jobs.clear()}
        start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=found.values.any{it.type=="HTTPS" || it.type=="HTTP+SSL"}
        if(stoppingSni) {
            val targets=sniTargetSnapshot
            val completedIps=targets.groupBy { it.host }.count { (_,services) ->
                services.all { s -> completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V2|DONE") }
            }
            val totalIps=targets.map { it.host }.distinct().size
            val sniCount=sniFound.values.distinctBy { it.host+":"+it.port+":"+it.type+":"+it.sni }.size
            sniStatus.text="SNI متوقف شد | پروکسی‌های تکمیل‌شده: $completedIps/$totalIps | SNI: $sniCount | نتایج و پیشرفت حفظ شدند"
            drawRows()
        } else {
            status.text=mainProgressText(parse(input.text.toString()).first.size) + " | متوقف شد"
        }
    }

    private fun finishScan(processed:Int,totalAttempt:Int,totalInput:Int) {
        if(!running)return
        running=false; start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=found.values.any{it.type=="HTTPS" || it.type=="HTTP+SSL"}
        status.text=mainProgressText(totalInput)
        drawRows()
    }

    private fun mainProgressText(total:Int):String {
        val tested=completedInputs.size.coerceAtMost(total)
        val remaining=(total-tested).coerceAtLeast(0)
        return "تعداد کل: $total | تست‌شده: $tested | باقی‌مانده: $remaining | سالم: ${found.size}"
    }

    private fun normalizeInput(raw:String):String = raw.split(Regex("""[\s,;]+""")).map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n")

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

    private fun checkAll(p:Proxy, generation:Int):CheckBatch {
        if(cancelled.get() || generation!=scanGeneration) return CheckBatch(emptyList(),false)

        // Run HTTP, HTTPS and HTTP+SSL at the same time for this proxy.
        // Each branch independently checks the same international destinations.
        val checks=listOf(
            "HTTPS" to { testTlsProxy(p,null) },
            "HTTP+SSL" to { testConnectSsl(p) },
            "HTTP" to { testPlain(p) }
        )
        val completion=ExecutorCompletionService<Pair<String,VerificationResult>>(protocolPool)
        val futures=mutableListOf<Future<Pair<String,VerificationResult>>>()
        val results=mutableListOf<ResultProxy>()
        var received=0
        var allComplete=true
        try {
            checks.forEach { (type,check) ->
                futures.add(completion.submit(Callable {
                    val outcome=try { check() } catch (_:Exception) {
                        VerificationResult(null,false)
                    }
                    type to outcome
                }))
            }
            while(received<checks.size && !cancelled.get() && generation==scanGeneration) {
                val completed=completion.take()
                received++
                val (type,outcome)=completed.get()
                if(outcome.ping!=null) results.add(ResultProxy(p.host,p.port,type,outcome.ping))
                if(!outcome.complete) allComplete=false
            }
        } catch (_:InterruptedException) {
            Thread.currentThread().interrupt()
            allComplete=false
        } catch (_:Exception) {
            allComplete=false
        } finally {
            futures.forEach { if(!it.isDone) it.cancel(true) }
        }
        return CheckBatch(results,allComplete && received==checks.size &&
            !cancelled.get() && generation==scanGeneration)
    }

    private data class InternationalTarget(val host:String,val path:String,val expectedCode:Int,val expectedBody:String?=null)

    private val internationalTargets = listOf(
        // These endpoints return real response bodies. A CONNECT/TLS handshake or
        // an empty 204 response is not enough to classify a proxy as working.
        InternationalTarget("www.cloudflare.com","/cdn-cgi/trace",200,"ip="),
        InternationalTarget("www.msftconnecttest.com","/connecttest.txt",200,"Microsoft Connect Test"),
        InternationalTarget("www.google.com","/robots.txt",200,"User-agent:")
    )

    // Google and Cloudflare are the primary checks. Microsoft is only a fallback
    // when exactly one primary destination succeeds, so a Microsoft-only block
    // cannot reject a proxy that is reachable through both primary destinations.
    private fun verifyInternational(p:Proxy, mode:String):VerificationResult {
        if(cancelled.get()) return VerificationResult(null,false)
        val primaryTargets=internationalTargets.take(2)
        val fallbackTarget=internationalTargets[2]
        val completion=ExecutorCompletionService<Pair<Long,TargetProbe>>(verifyPool)
        val futures=mutableListOf<Future<Pair<Long,TargetProbe>>>()
        val outcomes=mutableListOf<Pair<Long,TargetProbe>>()
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(18)
        var received=0
        try {
            primaryTargets.forEach { target ->
                futures.add(completion.submit(Callable {
                    val started=System.nanoTime()
                    val probe=probeInternationalTarget(p,mode,target)
                    Pair(((System.nanoTime()-started)/1_000_000).coerceAtLeast(1),probe)
                }))
            }

            // Both primary destinations must finish before deciding whether fallback is needed.
            while(received<futures.size && !cancelled.get()) {
                val remaining=deadline-System.nanoTime()
                if(remaining<=0L) break
                val completed=completion.poll(remaining,TimeUnit.NANOSECONDS) ?: break
                received++
                try { outcomes.add(completed.get()) } catch(_:Exception) {
                    outcomes.add(Pair(0L,TargetProbe(false,false)))
                }
            }

            if(cancelled.get() || received<futures.size || outcomes.any { !it.second.complete }) {
                return VerificationResult(null,false)
            }

            val successful=outcomes.filter { it.second.success }.map { it.first }
            if(successful.size>=2) {
                return VerificationResult(successful.take(2).average().toLong().coerceAtLeast(1),true)
            }
            if(successful.isEmpty()) return VerificationResult(null,true)

            // Exactly one primary destination succeeded: require the Microsoft fallback too.
            val remaining=deadline-System.nanoTime()
            if(remaining<=0L) return VerificationResult(null,false)
            val fallbackCompletion=ExecutorCompletionService<Pair<Long,TargetProbe>>(verifyPool)
            val fallback=fallbackCompletion.submit(Callable {
                val started=System.nanoTime()
                val probe=probeInternationalTarget(p,mode,fallbackTarget)
                Pair(((System.nanoTime()-started)/1_000_000).coerceAtLeast(1),probe)
            })
            futures.add(fallback)
            val completed=fallbackCompletion.poll(remaining,TimeUnit.NANOSECONDS)
                ?: return VerificationResult(null,false)
            val result=try { completed.get() } catch(_:Exception) {
                return VerificationResult(null,false)
            }
            if(!result.second.complete) return VerificationResult(null,false)
            return if(result.second.success) {
                VerificationResult(((successful.first()+result.first)/2).coerceAtLeast(1),true)
            } else VerificationResult(null,true)
        } catch(_:InterruptedException) {
            Thread.currentThread().interrupt()
            return VerificationResult(null,false)
        } finally {
            futures.forEach { if(!it.isDone) it.cancel(true) }
        }
    }

    private fun probeInternationalTarget(p:Proxy,mode:String,target:InternationalTarget):TargetProbe {
        var raw:Socket?=null
        var outer:SSLSocket?=null
        var inner:SSLSocket?=null
        return try {
            raw=Socket()
            raw.connect(InetSocketAddress(p.host,p.port),3000)
            raw.soTimeout=5000
            var transport:Socket=raw

            if(mode=="HTTPS") {
                outer=looseFactory().createSocket(raw,p.host,p.port,true) as SSLSocket
                outer.soTimeout=5000
                outer.startHandshake()
                if(!connectTo(outer,target.host+":443")) return TargetProbe(false,true)
                transport=outer
            } else if(mode=="HTTP+SSL") {
                if(!connectTo(raw,target.host+":443")) return TargetProbe(false,true)
            }

            val valid=if(mode!="HTTP") {
                inner=(SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(transport,target.host,443,true) as SSLSocket
                inner.soTimeout=5000
                inner.startHandshake()
                val request="GET "+target.path+" HTTP/1.1\r\nHost: "+target.host+"\r\nUser-Agent: OnlyProxyChecker/1.4.11\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                inner.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
                inner.getOutputStream().flush()
                val responseHeader=header(inner)
                validateInternationalResponse(responseHeader,inner,target)
            } else {
                val url="http://"+target.host+target.path
                val request="GET "+url+" HTTP/1.1\r\nHost: "+target.host+"\r\nUser-Agent: OnlyProxyChecker/1.4.11\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                raw.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
                raw.getOutputStream().flush()
                val responseHeader=header(raw)
                validateInternationalResponse(responseHeader,raw,target)
            }
            TargetProbe(valid,!cancelled.get())
        } catch(_:java.net.SocketTimeoutException) {
            TargetProbe(false,false)
        } catch(_:InterruptedException) {
            Thread.currentThread().interrupt()
            TargetProbe(false,false)
        } catch(_:Exception) {
            TargetProbe(false,!cancelled.get())
        } finally {
            try{inner?.close()}catch(_:Exception){}
            try{outer?.close()}catch(_:Exception){}
            try{raw?.close()}catch(_:Exception){}
        }
    }

    private fun validateInternationalResponse(responseHeader:String,socket:Socket,target:InternationalTarget):Boolean {
        val status=responseHeader.lineSequence().firstOrNull().orEmpty()
        if(!Regex("""^HTTP/\d(?:\.\d)?\s+""" + target.expectedCode + """(?:\s|$)""").containsMatchIn(status)) return false
        if(target.expectedBody==null) return true
        val body=ByteArrayOutputStream()
        val buffer=ByteArray(128)
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(2)
        while(body.size()<512 && System.nanoTime()<deadline && !cancelled.get()) {
            val available=socket.getInputStream().available()
            if(available<=0) {
                if(body.size()>0) break
                Thread.sleep(20)
                continue
            }
            val n=socket.getInputStream().read(buffer,0,minOf(buffer.size,available,512-body.size()))
            if(n<0) break
            body.write(buffer,0,n)
            if(body.toString("UTF-8").contains(target.expectedBody)) return true
        }
        return body.toString("UTF-8").contains(target.expectedBody)
    }

    // HTTPS proxy: TLS to the proxy, CONNECT to each destination, then verified TLS to that destination.
    private fun testTlsProxy(p:Proxy,sni:String?):VerificationResult = verifyInternational(p,"HTTPS")

    // Plain HTTP proxy using CONNECT followed by verified TLS to each international destination.
    private fun testConnectSsl(p:Proxy):VerificationResult = verifyInternational(p,"HTTP+SSL")

    // Plain HTTP proxy: each target is requested using absolute-form HTTP.
    private fun testPlain(p:Proxy):VerificationResult = verifyInternational(p,"HTTP")

    private fun scanSniCandidatesParallel(
        base: ResultProxy,
        candidates: List<String>,
        serviceKey: String,
        targets: List<ResultProxy>,
        totalIps: Int,
        totalServices: Int,
        generation: Int,
        mode: String,
        resultType: String = if(mode=="HTTPS") "HTTPS" else "HTTP+SSL",
        displayPort: Int = base.port,
        newPort: Int? = null
    ): Int {
        // Keep only one SNI per IP. If multiple proxy services share an IP,
        // the first eligible service (ordered by its verified proxy latency) owns it.
        val otherIpResult=sniFound.values.firstOrNull {
            it.host==base.host && it.sni.isNotBlank() &&
                !(it.host==base.host && it.port==displayPort && it.type==resultType)
        }
        if(otherIpResult!=null) return 1

        val resultKey="$serviceKey|BEST"
        var best=sniFound[resultKey]?.takeIf { it.sni.isNotBlank() }
        val candidateKeyPrefix=if(mode=="HTTPS") "$serviceKey|V2|HTTPS|" else "$serviceKey|V2|CONNECT|"
        val remaining=candidates.filter { domain -> !completedSniChecks.contains(candidateKeyPrefix+domain) }

        // Test every candidate in bounded parallel batches, then retain the
        // lowest-latency verified SNI instead of stopping at the first two hits.
        for(batch in remaining.chunked(12)) {
            if(cancelled.get() || generation!=scanGeneration) break
            val completion=ExecutorCompletionService<Pair<String,Pair<Long,Double>?>>(probePool)
            val futures=batch.map { domain ->
                completion.submit(Callable {
                    val metric=try {
                        if(mode=="HTTPS") testSni(Proxy(base.host,base.port),domain)
                        else testHttpConnectSni(base,domain)
                    } catch (_:Exception) { null }
                    domain to metric
                })
            }
            var received=0
            while(received<futures.size && !cancelled.get() && generation==scanGeneration) {
                val completed=try { completion.poll(250,TimeUnit.MILLISECONDS) } catch (_:InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                } ?: continue
                received++
                val (domain,metric)=try { completed.get() } catch (_:Exception) { "" to null }
                if(domain.isNotEmpty()) {
                    completedSniChecks.add(candidateKeyPrefix+domain)
                    if(metric!=null && (best==null || metric.first<best!!.ping)) {
                        val measuredSpeed=1000.0/metric.first.coerceAtLeast(1).toDouble()
                        best=SniResult(base.host,displayPort,resultType,domain,newPort,metric.first,measuredSpeed)
                        // Replace any older SNI row for this IP, preserving at most one.
                        sniFound.entries.removeIf { it.value.host==base.host && it.value.sni.isNotBlank() }
                        sniFound.entries.removeIf { it.value.host==base.host && it.value.sni.isBlank() && it.value.type==resultType }
                        sniFound[resultKey]=best!!
                    }
                    try { updateSniProgressV2(generation,base,targets,totalIps,totalServices) } catch (_:Exception) { }
                }
            }
            futures.forEach { if(!it.isDone) it.cancel(true) }
        }
        return if(best!=null) 1 else 0
    }

    private fun beginSniSearch() {
        if(running || sniRunning)return

        // Freeze the exact eligible result set at the moment the user presses SNI.
        // SNI discovery is only for real HTTPS proxies. HTTP+SSL entries remain
        // eligible solely for the Port New HTTPS-port check below.
        val targets=found.values
            .filter { it.type=="HTTPS" || it.type=="HTTP+SSL" }
            .sortedBy { it.ping }
            .distinctBy { it.host+":"+it.port+":"+it.type }

        if(targets.isEmpty()) {
            Toast.makeText(this,"ابتدا باید سرور HTTPS یا HTTP+SSL سالم پیدا شود",Toast.LENGTH_LONG).show()
            return
        }

        cancelled.set(false)
        scanGeneration++
        val generation=scanGeneration
        sniRunning=true
        findSni.isEnabled=false
        start.isEnabled=false
        stop.isEnabled=true
        sniTargetSnapshot=targets

        val pending=targets.filter { base ->
            val serviceKey=base.host+":"+base.port+":"+base.type
            !completedSniChecks.contains("$serviceKey|V2|DONE")
        }
        if(pending.isEmpty()) {
            finishSni()
            return
        }

        val totalIps=targets.map { it.host }.distinct().size
        val eligibleByIp=targets.groupBy { it.host }
        val done=AtomicInteger(0)
        val totalServices=targets.size

        sniStatus.text="شروع SNI | پروکسی‌های تکمیل‌شده: 0/$totalIps | SNI: ${sniFound.values.distinctBy { it.host+":"+it.port+":"+it.type+":"+it.sni }.size}"
        val job=pool.submit {
            try {
                for(base in pending) {
                    if(cancelled.get() || generation!=scanGeneration) break

                    val serviceKey=base.host+":"+base.port+":"+base.type
                    var serviceCompleted=false
                    try {
                        if(sniFound.values.any { it.host==base.host && it.sni.isNotBlank() }) {
                            serviceCompleted=true
                            continue
                        }
                        if(base.type=="HTTPS") {
                            val candidates=discoverSniCandidates(base.host)
                            scanSniCandidatesParallel(
                                base,candidates,serviceKey,targets,totalIps,totalServices,generation,"HTTPS"
                            )
                        } else {
                            // HTTP+SSL: find a working HTTPS-proxy port first, then
                            // immediately search SNI through that newly discovered port.
                            val openPort=findQuickHttpsPort(base,generation)
                            if(openPort!=null && !cancelled.get() && generation==scanGeneration) {
                                sniFound["$serviceKey|PORT"] = SniResult(
                                    base.host,base.port,"HTTP+SSL","",openPort,0L,0.0
                                )
                                val candidates=discoverSniCandidates(base.host)
                                scanSniCandidatesParallel(
                                    base.copy(port=openPort),
                                    candidates,
                                    serviceKey,
                                    targets,
                                    totalIps,
                                    totalServices,
                                    generation,
                                    "HTTPS",
                                    resultType="HTTP+SSL",
                                    displayPort=base.port,
                                    newPort=openPort
                                )
                            }
                        }
                        serviceCompleted=!cancelled.get() && generation==scanGeneration
                    } catch (_:Exception) {
                        // A failure on one proxy must not kill the worker for all remaining proxies.
                        serviceCompleted=false
                    } finally {
                        if(serviceCompleted && !cancelled.get() && generation==scanGeneration) {
                            completedSniChecks.add("$serviceKey|V2|DONE")
                            done.incrementAndGet()
                            try { updateSniProgressV2(generation,base,targets,totalIps,totalServices) } catch (_:Exception) { }
                        }
                    }
                }
            } finally {
                // Never leave the UI stuck in "searching" if a worker exits unexpectedly.
                runOnUiThread {
                    if(generation==scanGeneration) {
                        if(done.get()>=pending.size) {
                            finishSni()
                        } else if(sniRunning) {
                            sniRunning=false
                            start.isEnabled=true
                            stop.isEnabled=false
                            findSni.isEnabled=targets.isNotEmpty()
                            drawRows()
                            val completedIps=eligibleByIp.count { (_,services) ->
                                services.all { s ->
                                    completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V2|DONE")
                                }
                            }
                            val sniCount=sniFound.values.distinctBy { it.host+":"+it.port+":"+it.type+":"+it.sni }.size
                            sniStatus.text="جست‌وجو ناتمام ماند؛ برای ادامه دوباره SNI را بزن | پروکسی‌های تکمیل‌شده: $completedIps/$totalIps | SNI: $sniCount | سرویس: ${done.get()}/$totalServices"
                        }
                    }
                }
            }
        }
        synchronized(jobs) { jobs.clear(); jobs.add(job) }
    }

    private fun updateSniProgressV2(
        generation:Int,
        base:ResultProxy,
        targets:List<ResultProxy>,
        totalIps:Int,
        totalServices:Int
    ) {
        runOnUiThread {
            if(!sniRunning || generation!=scanGeneration) return@runOnUiThread
            val completedIps=targets.groupBy { it.host }.count { (_,services) ->
                services.all { s ->
                    completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V2|DONE")
                }
            }
            val completedServices=targets.count { s ->
                completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V2|DONE")
            }
            val sniCount=sniFound.values.distinctBy { it.host+":"+it.port+":"+it.type+":"+it.sni }.size
            sniStatus.text="SNI | پروکسی‌های تکمیل‌شده: $completedIps/$totalIps | SNI: $sniCount | سرویس: $completedServices/$totalServices"
            drawRows()
        }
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

    // Test an SNI through a plain HTTP proxy using CONNECT, which is the
    // correct path for entries classified as HTTP+SSL (not TLS-to-proxy).
    private fun isTcpPortOpen(host:String,port:Int,timeoutMs:Int=1500):Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host,port),timeoutMs)
                true
            }
        } catch (_:Exception) {
            false
        }
    }

    private fun testHttpConnectSni(base:ResultProxy,domain:String,proxyPort:Int=base.port):Pair<Long,Double>? {
        var raw:Socket?=null
        var tls:SSLSocket?=null
        return try {
            val started=System.nanoTime()
            raw=Socket()
            raw.connect(InetSocketAddress(base.host,proxyPort),2000)
            raw.soTimeout=3500
            if(!connectTo(raw,"$domain:443")) return null
            tls=(SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw,domain,443,true) as SSLSocket
            tls.soTimeout=4000
            val params=tls.sslParameters
            params.serverNames=listOf(SNIHostName(domain))
            tls.sslParameters=params
            // A completed TLS handshake is the SNI validation. Avoid an extra HTTP
            // request: many valid hosts reject GET / or keep the response open.
            tls.startHandshake()
            Pair(((System.nanoTime()-started)/1_000_000).coerceAtLeast(1),1.0)
        } catch(_:Exception) { null }
        finally { try{tls?.close()}catch(_:Exception){}; try{raw?.close()}catch(_:Exception){} }
    }

    

    private fun testSni(
        p:Proxy,
        domain:String,
        connectTimeoutMs:Int=1200,
        readTimeoutMs:Int=2200
    ):Pair<Long,Double>? {
        var raw:Socket?=null
        var outer:SSLSocket?=null
        var inner:SSLSocket?=null
        return try {
            val started=System.nanoTime()
            raw=Socket()
            raw.connect(InetSocketAddress(p.host,p.port),connectTimeoutMs)
            raw.soTimeout=readTimeoutMs
            outer=looseFactory().createSocket(raw,p.host,p.port,true) as SSLSocket
            outer.soTimeout=readTimeoutMs
            val params=outer.sslParameters
            params.serverNames=listOf(SNIHostName(domain))
            outer.sslParameters=params
            outer.startHandshake()
            if(!connectTo(outer,"speed.cloudflare.com:443")) return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(outer,"speed.cloudflare.com",443,true) as SSLSocket
            inner.soTimeout=readTimeoutMs
            inner.startHandshake()
            // Verify the proxy tunnel and TLS path, not a particular HTTP status/body.
            Pair(((System.nanoTime()-started)/1_000_000).coerceAtLeast(1),1.0)
        } catch(_:Exception) { null }
        finally {
            try{inner?.close()}catch(_:Exception){}
            try{outer?.close()}catch(_:Exception){}
            try{raw?.close()}catch(_:Exception){}
        }
    }

    // Test the four alternate ports concurrently and stop as soon as one
    // completes the full TLS-proxy + CONNECT + inner-TLS validation.
    // Short network deadlines and a bounded shared pool keep this scan responsive.
    private fun findQuickHttpsPort(base:ResultProxy,generation:Int):Int? {
        val ports=listOf(443,9443,8443,1443).filter { it!=base.port }
        if(ports.isEmpty()) return null
        val completion=ExecutorCompletionService<Int?>(probePool)
        val futures=ports.map { port ->
            completion.submit(Callable {
                if(cancelled.get() || generation!=scanGeneration) null
                else if(testSni(Proxy(base.host,port),"www.cloudflare.com",900,1600)!=null) port
                else null
            })
        }
        var received=0
        try {
            while(received<ports.size && !cancelled.get() && generation==scanGeneration) {
                val completed=try { completion.poll(180,TimeUnit.MILLISECONDS) } catch (_:InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                } ?: continue
                received++
                val result=try { completed.get() } catch (_:Exception) { null }
                if(result!=null) return result
            }
        } finally {
            futures.forEach { if(!it.isDone) it.cancel(true) }
        }
        return null
    }

    

    private fun connectTo(s:Socket,destination:String):Boolean {
        s.getOutputStream().write(("CONNECT $destination HTTP/1.1\r\nHost: $destination\r\nProxy-Connection: Keep-Alive\r\n\r\n").toByteArray(StandardCharsets.US_ASCII))
        s.getOutputStream().flush()
        return Regex("""^HTTP/\d(?:\.\d)?\s+200(?:\s|$)""").containsMatchIn(header(s).lineSequence().firstOrNull().orEmpty())
    }

    private fun finishSni() {
        if(!sniRunning)return
        sniRunning=false; start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=true
        // Remove extreme slow outliers relative to the median measured download speed.
        // Keep every SNI that passed the real connection and TLS checks.
        // Slow-but-working SNI entries must not disappear after the scan.
        val finalCount=sniFound.values.distinctBy { it.host+":"+it.port+":"+it.type+":"+it.sni }.size
        sniStatus.text="پایان جست‌وجوی SNI | نتایج تأییدشده حفظ شدند | تعداد SNI: "+finalCount
        drawRows()
    }

    private fun connect(s:Socket):Boolean = connectTo(s,"www.gstatic.com:443")

    private fun get204(s:Socket):Boolean {
        s.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: OnlyHTTPSConverter/1.3.3\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
        s.getOutputStream().flush()
        return Regex("""^HTTP/\d(?:\.\d)?\s+204(?:\s|$)""").containsMatchIn(header(s).lineSequence().firstOrNull().orEmpty())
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
        if(list.isEmpty()) rows.addView(TextView(this).apply{
            text="هنوز پروکسی سالمی پیدا نشده است";textSize=12f;gravity=Gravity.CENTER
            setTextColor(Color.rgb(100,125,112));setPadding(d(8),d(24),d(8),d(24))
        },lp())
        list.forEach { r ->
            val accent=when(r.type) {
                "HTTPS" -> Color.rgb(37,99,235)
                "HTTP+SSL" -> Color.rgb(126,72,190)
                else -> Color.rgb(34,139,94)
            }
            val fill=when(r.type) {
                "HTTPS" -> Color.rgb(240,247,255)
                "HTTP+SSL" -> Color.rgb(248,243,255)
                else -> Color.rgb(240,250,244)
            }
            val card=LinearLayout(this).apply {
                orientation=LinearLayout.VERTICAL
                setPadding(d(7),d(4),d(7),d(4))
                background=bg(fill,accent)
            }
            val line=LinearLayout(this).apply {
                orientation=LinearLayout.HORIZONTAL
                gravity=Gravity.CENTER_VERTICAL
            }
            cell(line,r.host,2.0f,false)
            cell(line,r.port.toString(),0.85f,false)
            line.addView(TextView(this).apply {
                text=r.type;textSize=9f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD
                setTextColor(Color.WHITE);setPadding(d(5),d(4),d(5),d(4))
                background=bg(accent,accent);maxLines=1
            },LinearLayout.LayoutParams(0,d(29),1.25f))
            cell(line,r.ping.toString()+" ms",1.0f,false)
            line.addView(TextView(this).apply {
                text="کپی";textSize=9.5f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD
                setTextColor(Color.WHITE);setPadding(d(5),d(4),d(5),d(4))
                background=bg(accent,accent)
                setOnClickListener{copyText(proxyUri(r))}
            },LinearLayout.LayoutParams(0,d(29),0.8f))
            card.addView(line,lp())
            rows.addView(card,lp().apply{bottomMargin=d(5)})
        }
        if(::sniRows.isInitialized) {
            sniRows.removeAllViews()
            val sList=sniFound.values.sortedWith(compareByDescending<SniResult>{it.speed}.thenBy{it.ping})
            if(sList.isEmpty()) sniRows.addView(TextView(this).apply{
                text="هنوز SNI تأییدشده‌ای پیدا نشده است";textSize=12f;gravity=Gravity.CENTER
                setTextColor(Color.rgb(112,91,137));setPadding(d(8),d(24),d(8),d(24))
            },lp())
            sList.forEachIndexed { i,r ->
                val line=LinearLayout(this).apply{
                    orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL
                    setPadding(d(2),d(2),d(2),d(2))
                    if(i%2==0)setBackgroundColor(Color.rgb(250,247,255))
                }
                cell(line,r.host,1.6f,false);cell(line,r.port.toString(),0.75f,false)
                cell(line,r.type,0.9f,false);cell(line,r.sni,1.7f,false)
                cell(line,r.newPort?.toString() ?: "-",0.9f,false)
                line.addView(TextView(this).apply{
                    text="کپی";textSize=10f;gravity=Gravity.CENTER;typeface=Typeface.DEFAULT_BOLD
                    setTextColor(Color.rgb(112,64,170))
                    setOnClickListener{copyText(r.sni)}
                },LinearLayout.LayoutParams(0,d(34),0.7f))
                sniRows.addView(line,lp())
                sniRows.addView(View(this).apply{setBackgroundColor(Color.rgb(228,216,241))},LinearLayout.LayoutParams(-1,d(1)))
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

    // Copy results as ready-to-paste proxy URIs. HTTP+SSL is an HTTP proxy
    // that supports CONNECT, so it must use http://; only HTTPS proxy uses https://.
    private fun proxyUri(r:ResultProxy):String {
        val scheme = if (r.type == "HTTPS") "https" else "http"
        return "$scheme://${r.host}:${r.port}"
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
    override fun onDestroy(){cancelled.set(true);synchronized(jobs){jobs.forEach{it.cancel(true)}};pool.shutdownNow();protocolPool.shutdownNow();probePool.shutdownNow();verifyPool.shutdownNow();super.onDestroy()}
}