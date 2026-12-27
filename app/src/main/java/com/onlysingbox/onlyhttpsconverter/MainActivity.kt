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
import java.util.concurrent.atomic.AtomicLong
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
    data class SniResult(val host:String,val port:Int,val type:String,val sni:String,val ping:Long,val speed:Double)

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

        // Keep the source text off the main screen; it is edited in a dedicated dialog.
        input = EditText(this).apply {
            hint = "هر خط یک پروکسی\nIP:PORT یا http://IP:PORT یا https://IP:PORT"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            gravity = Gravity.TOP or Gravity.START; minLines = 4; maxLines = 7; textSize = 14f
            setPadding(d(12),d(10),d(12),d(10)); background = bg(Color.WHITE, Color.rgb(168,199,229))
        }
        var normalizingInput = false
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
        body.addView(btn("ورود پروکسی", Color.rgb(48,126,205)) { showInputDialog() },lp().apply { bottomMargin=d(9) })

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
        outputCard.addView(scroll,LinearLayout.LayoutParams(-1,d(210)))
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
        cell(sniHeader,"IP",1.7f,true);cell(sniHeader,"Port",0.85f,true);cell(sniHeader,"Type",1.0f,true);cell(sniHeader,"SNI",2.0f,true);cell(sniHeader,"کپی SNI",0.8f,true)
        sniCard.addView(sniHeader,lp());sniCard.addView(View(this).apply{setBackgroundColor(Color.rgb(218,199,241))},LinearLayout.LayoutParams(-1,d(1)))
        val sniScroll=ScrollView(this).apply{isVerticalScrollBarEnabled=true;overScrollMode=View.OVER_SCROLL_IF_CONTENT_SCROLLS}
        enableIndependentScroll(sniScroll)
        sniRows=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL};sniScroll.addView(sniRows,LinearLayout.LayoutParams(-1,-2))
        sniCard.addView(sniScroll,LinearLayout.LayoutParams(-1,d(210)))
        body.addView(sniCard,lp().apply{topMargin=d(8)})
        body.addView(TextView(this).apply { text="جست‌وجوی SNI فقط برای پروکسی‌های HTTPS انجام می‌شود؛ برای HTTP و HTTP+SSL هیچ SNI یا پورت جدیدی جست‌وجو نمی‌شود."; textSize=10.5f; setTextColor(Color.rgb(91,107,126)); setPadding(d(3),d(5),d(3),d(5)) },lp())

        outer.addView(body); page.addView(outer,LinearLayout.LayoutParams(-1,0,1f)); setContentView(page)
        // Android 15 enforces edge-to-edge for targetSdk 35. Keep the bottom of
        // the scrollable page above the system navigation/back gesture area.
        page.setOnApplyWindowInsetsListener { view, insets ->
            val navBottom = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                insets.getInsets(android.view.WindowInsets.Type.navigationBars()).bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetBottom
            }
            view.setPadding(d(14), d(14), d(14), navBottom + d(14))
            insets
        }
        page.requestApplyInsets()
        drawRows()
    }

    private fun showInputDialog() {
        val editor = EditText(this).apply {
            setText(input.text)
            hint = "هر خط یک پروکسی: IP:PORT یا http(s)://IP:PORT"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            gravity = Gravity.TOP or Gravity.START
            minLines = 7
            maxLines = 12
            textSize = 14f
            setTextColor(Color.rgb(65, 45, 0))
            setHintTextColor(Color.rgb(130, 95, 15))
            setPadding(d(12),d(10),d(12),d(10))
            background = bg(Color.rgb(255, 224, 75), Color.rgb(245, 158, 11))
        }
        // Convert pasted space/comma/semicolon-separated proxy lists into one proxy per line
        // immediately, so the editor always shows the same format that will be saved.
        var normalizingDialogInput = false
        editor.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                if (normalizingDialogInput || s == null) return
                val raw = s.toString()
                val normalized = normalizeInput(raw)
                if (normalized != raw) {
                    normalizingDialogInput = true
                    editor.setText(normalized)
                    editor.setSelection(editor.text.length)
                    normalizingDialogInput = false
                }
            }
        })
        val content = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(Color.rgb(255, 213, 45))
            setPadding(d(5), d(5), d(5), d(5))
            addView(editor, LinearLayout.LayoutParams(-1, d(220)))
        }
        val dialog = android.app.AlertDialog.Builder(this)
            .setTitle("ورود پروکسی‌ها")
            .setView(content)
            .setNegativeButton("انصراف", null)
            .setPositiveButton("ذخیره", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val normalized = normalizeInput(editor.text.toString())
                input.setText(normalized)
                input.setSelection(input.text.length)
                dialog.dismiss()
                Toast.makeText(this, if(normalized.isBlank()) "ورودی خالی است" else "ورودی پروکسی ذخیره شد", Toast.LENGTH_SHORT).show()
            }
        }
        dialog.show()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        dialog.window?.decorView?.setBackgroundColor(Color.rgb(255, 213, 45))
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
            findSni.isEnabled=found.values.any{it.type=="HTTPS"}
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
        val renderedFoundCount=AtomicInteger(found.size)
        val lastRowsRefresh=AtomicLong(0L)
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
                                    status.text=mainProgressText(parsed.first.size)
                                    val now=System.currentTimeMillis()
                                    val currentFound=found.size
                                    val last=lastRowsRefresh.get()
                                    // Refresh visible results at most about once per second,
                                    // and always show the final batch. This keeps live output
                                    // without rebuilding the whole list for every proxy.
                                    if(currentFound>renderedFoundCount.get() &&
                                        (n==list.size || now-last>=1000L)) {
                                        drawRows()
                                        renderedFoundCount.set(found.size)
                                        lastRowsRefresh.set(now)
                                    }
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
        start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=found.values.any{it.type=="HTTPS"}
        if(stoppingSni) {
            val targets=sniTargetSnapshot
            val completedIps=targets.groupBy { it.host }.count { (_,services) ->
                services.all { s -> completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V3|DONE") }
            }
            val totalIps=targets.map { it.host }.distinct().size
            val sniCount=sniFound.values.map { it.host }.distinct().size
            val noSni=(completedIps-sniCount).coerceAtLeast(0)
            val remaining=(totalIps-completedIps).coerceAtLeast(0)
            sniStatus.text="SNI متوقف شد | HTTPS: $totalIps | بررسی‌شده: $completedIps | SNI: $sniCount | بدون SNI معتبر: $noSni | باقی‌مانده: $remaining"
            drawRows()
        } else {
            status.text=mainProgressText(parse(input.text.toString()).first.size) + " | متوقف شد"
        }
    }

    private fun finishScan(processed:Int,totalAttempt:Int,totalInput:Int) {
        if(!running)return
        running=false; start.isEnabled=true; stop.isEnabled=false; findSni.isEnabled=found.values.any{it.type=="HTTPS"}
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

    // NekoBox-style URL testing: every request travels through the candidate proxy,
    // and RTT is measured until a valid HTTP response is received. The four checks
    // cover four independent providers; Cloudflare's endpoint also verifies HTTP 204.
    private val internationalTargets = listOf(
        InternationalTarget("cp.cloudflare.com","/generate_204",204,null),
        InternationalTarget("www.msftconnecttest.com","/connecttest.txt",200,"Microsoft Connect Test"),
        InternationalTarget("captive.apple.com","/hotspot-detect.html",200,"Success"),
        InternationalTarget("detectportal.firefox.com","/success.txt",200,"success")
    )
    // Plain HTTP proxies are tested with absolute-form HTTP requests, not CONNECT.
    // Keep the same four providers so all three proxy types face equivalent checks.
    private val plainHttpTargets = listOf(
        InternationalTarget("cp.cloudflare.com","/generate_204",204,null),
        InternationalTarget("www.msftconnecttest.com","/connecttest.txt",200,"Microsoft Connect Test"),
        InternationalTarget("captive.apple.com","/hotspot-detect.html",200,"Success"),
        InternationalTarget("detectportal.firefox.com","/success.txt",200,"success")
    )

    // A proxy is accepted when at least three of four independent destinations
    // return their expected response through the selected proxy protocol.
    private fun verifyInternational(p:Proxy, mode:String):VerificationResult {
        if(cancelled.get()) return VerificationResult(null,false)
        val targets=if(mode=="HTTP") plainHttpTargets else internationalTargets
        val completion=ExecutorCompletionService<Pair<Long,TargetProbe>>(verifyPool)
        val futures=mutableListOf<Future<Pair<Long,TargetProbe>>>()
        val outcomes=mutableListOf<Pair<Long,TargetProbe>>()
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(14)
        try {
            targets.forEach { target ->
                futures.add(completion.submit(Callable {
                    val started=System.nanoTime()
                    val probe=probeInternationalTarget(p,mode,target)
                    Pair(((System.nanoTime()-started)/1_000_000).coerceAtLeast(1),probe)
                }))
            }
            var received=0
            while(received<targets.size && !cancelled.get()) {
                val remaining=deadline-System.nanoTime()
                if(remaining<=0L) break
                val completed=completion.poll(remaining,TimeUnit.NANOSECONDS) ?: break
                received++
                outcomes.add(try { completed.get() } catch(_:Exception) {
                    Pair(0L,TargetProbe(false,!cancelled.get()))
                })
            }
            if(cancelled.get() || outcomes.any { !it.second.complete }) {
                return VerificationResult(null,false)
            }
            // Accept three valid destinations out of four. The Cloudflare probe
            // must return a real 204 response to count; the other providers must
            // return their expected status and body. A slow fourth target cannot reject it.
            val successful=outcomes.filter { it.second.success }.map { it.first }.sorted()
            return if(successful.size>=3) {
                VerificationResult(successful.average().toLong().coerceAtLeast(1),true)
            } else if(received==targets.size) {
                VerificationResult(null,true)
            } else {
                VerificationResult(null,false)
            }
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
            raw.soTimeout=3000
            var transport:Socket=raw

            if(mode=="HTTPS") {
                outer=looseFactory().createSocket(raw,p.host,p.port,true) as SSLSocket
                outer.soTimeout=3000
                outer.startHandshake()
                if(!connectTo(outer,target.host+":443")) return TargetProbe(false,true)
                transport=outer
            } else if(mode=="HTTP+SSL") {
                if(!connectTo(raw,target.host+":443")) return TargetProbe(false,true)
            }

            val valid=if(mode!="HTTP") {
                inner=(SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(transport,target.host,443,true) as SSLSocket
                inner.soTimeout=3000
                inner.startHandshake()
                val request="GET "+target.path+" HTTP/1.1\r\nHost: "+target.host+"\r\nUser-Agent: OnlyProxyChecker/2.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
                inner.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
                inner.getOutputStream().flush()
                val responseHeader=header(inner)
                validateInternationalResponse(responseHeader,inner,target)
            } else {
                val url="http://"+target.host+target.path
                val request="GET "+url+" HTTP/1.1\r\nHost: "+target.host+"\r\nUser-Agent: OnlyProxyChecker/2.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
                raw.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
                raw.getOutputStream().flush()
                val responseHeader=header(raw)
                validateInternationalResponse(responseHeader,raw,target)
            }
            TargetProbe(valid,!cancelled.get())
        } catch(_:java.net.SocketTimeoutException) {
            // A timed-out destination is a failed probe, not an aborted whole scan.
            TargetProbe(false,!cancelled.get())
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
        val buffer=ByteArray(256)
        val marker=target.expectedBody
        val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(3)
        val stream=socket.getInputStream()
        while(body.size()<4096 && System.nanoTime()<deadline && !cancelled.get()) {
            val n=try { stream.read(buffer,0,minOf(buffer.size,4096-body.size())) }
                catch(_:java.net.SocketTimeoutException) { break }
            if(n<0) break
            if(n==0) continue
            body.write(buffer,0,n)
            if(body.toString("UTF-8").contains(marker)) return true
        }
        return body.toString("UTF-8").contains(marker)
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
        generation: Int
    ): Int {
        // Keep one verified SNI per HTTPS proxy IP. Test all remaining Iranian
        // candidates in parallel, then give only failed candidates one longer retry.
        if(sniFound.values.any { it.host==base.host && it.sni.isNotBlank() }) return 1
        val resultKey="$serviceKey|BEST"
        var best=sniFound[resultKey]?.takeIf { it.sni.isNotBlank() }
        val candidateKeyPrefix="$serviceKey|V3|HTTPS|"
        val remaining=candidates.filter { domain -> !completedSniChecks.contains(candidateKeyPrefix+domain) }
        val failedCandidates=mutableListOf<String>()

        fun acceptResult(domain:String,metric:Pair<Long,Double>?) {
            if(metric!=null && (best==null || metric.first<best!!.ping)) {
                val measuredSpeed=1000.0/metric.first.coerceAtLeast(1).toDouble()
                best=SniResult(base.host,base.port,"HTTPS",domain,metric.first,measuredSpeed)
                sniFound.entries.removeIf { it.value.host==base.host }
                sniFound[resultKey]=best!!
            } else if(metric==null) {
                failedCandidates.add(domain)
            }
        }

        // First pass: broad parallel sweep without changing the existing candidate list.
        for(batch in remaining.chunked(12)) {
            if(cancelled.get() || generation!=scanGeneration) break
            val completion=ExecutorCompletionService<Pair<String,Pair<Long,Double>?>>(probePool)
            val futures=batch.map { domain ->
                completion.submit(Callable {
                    val metric=try { testSni(Proxy(base.host,base.port),domain) }
                    catch (_:Exception) { null }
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
                    acceptResult(domain,metric)
                    try { updateSniProgressV2(generation,base,targets,totalIps,totalServices) } catch (_:Exception) { }
                }
            }
            futures.forEach { if(!it.isDone) it.cancel(true) }
        }

        // Second pass: retry only candidates that failed, with longer socket timeouts.
        // This recovers occasional slow handshakes without rechecking successful names.
        if(!cancelled.get() && generation==scanGeneration && best==null) {
            for(batch in failedCandidates.distinct().chunked(6)) {
                if(cancelled.get() || generation!=scanGeneration) break
                val completion=ExecutorCompletionService<Pair<String,Pair<Long,Double>?>>(probePool)
                val futures=batch.map { domain ->
                    completion.submit(Callable {
                        val metric=try {
                            testSni(Proxy(base.host,base.port),domain,2500,5000)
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
                        if(metric!=null) {
                            val measuredSpeed=1000.0/metric.first.coerceAtLeast(1).toDouble()
                            best=SniResult(base.host,base.port,"HTTPS",domain,metric.first,measuredSpeed)
                            sniFound.entries.removeIf { it.value.host==base.host }
                            sniFound[resultKey]=best!!
                        }
                        try { updateSniProgressV2(generation,base,targets,totalIps,totalServices) } catch (_:Exception) { }
                    }
                }
                futures.forEach { if(!it.isDone) it.cancel(true) }
                if(best!=null) break
            }
        }
        return if(best!=null) 1 else 0
    }

    private fun beginSniSearch() {
        if(running || sniRunning)return

        // One eligible target per HTTPS proxy IP; other proxy types are excluded.
        val targets=found.values
            .filter { it.type=="HTTPS" }
            .sortedBy { it.ping }
            .distinctBy { it.host }

        if(targets.isEmpty()) {
            Toast.makeText(this,"ابتدا باید سرور HTTPS سالم پیدا شود",Toast.LENGTH_LONG).show()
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
            !completedSniChecks.contains("$serviceKey|V3|DONE")
        }
        val totalIps=targets.size
        val done=AtomicInteger(targets.size-pending.size)
        val totalServices=targets.size
        val currentSni=sniFound.values.map { it.host }.distinct().size
        sniStatus.text="شروع SNI | HTTPS واجد شرایط: $totalIps | بررسی‌شده: ${done.get()}/$totalIps | SNI پیدا‌شده: $currentSni"

        if(pending.isEmpty()) {
            finishSni()
            return
        }

        val completion=ExecutorCompletionService<Boolean>(pool)
        val serviceFutures=mutableListOf<Future<Boolean>>()
        pending.forEach { base ->
            serviceFutures.add(completion.submit(Callable {
                val serviceKey=base.host+":"+base.port+":"+base.type
                var serviceCompleted=false
                try {
                    if(!sniFound.values.any { it.host==base.host && it.sni.isNotBlank() }) {
                        val candidates=discoverSniCandidates(base.host)
                        scanSniCandidatesParallel(base,candidates,serviceKey,targets,totalIps,totalServices,generation)
                    }
                    serviceCompleted=!cancelled.get() && generation==scanGeneration
                } catch (_:Exception) {
                    serviceCompleted=false
                } finally {
                    if(serviceCompleted && !cancelled.get() && generation==scanGeneration) {
                        completedSniChecks.add("$serviceKey|V3|DONE")
                        done.incrementAndGet()
                        try { updateSniProgressV2(generation,base,targets,totalIps,totalServices) } catch (_:Exception) { }
                    }
                }
                serviceCompleted
            }))
        }

        val coordinator=pool.submit {
            var received=0
            try {
                while(received<pending.size && !cancelled.get() && generation==scanGeneration) {
                    completion.take().get()
                    received++
                }
            } catch(_:InterruptedException) {
                Thread.currentThread().interrupt()
            } catch(_:Exception) {
            }
            runOnUiThread {
                if(generation==scanGeneration) {
                    if(!cancelled.get() && done.get()>=totalIps) {
                        finishSni()
                    } else if(sniRunning) {
                        sniRunning=false
                        start.isEnabled=true
                        stop.isEnabled=false
                        findSni.isEnabled=targets.isNotEmpty()
                        drawRows()
                        val checked=targets.count { s ->
                            completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V3|DONE")
                        }
                        val foundCount=sniFound.values.map { it.host }.distinct().size
                        val noSni=(checked-foundCount).coerceAtLeast(0)
                        val remaining=(totalIps-checked).coerceAtLeast(0)
                        sniStatus.text="جست‌وجو متوقف/ناتمام | HTTPS: $totalIps | بررسی‌شده: $checked | SNI: $foundCount | بدون SNI معتبر: $noSni | باقی‌مانده: $remaining"
                    }
                }
            }
        }
        synchronized(jobs) {
            jobs.clear()
            jobs.addAll(serviceFutures)
            jobs.add(coordinator)
        }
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
            val completedServices=targets.count { s ->
                completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V3|DONE")
            }
            val sniCount=sniFound.values.map { it.host }.distinct().size
            val noSni=(completedServices-sniCount).coerceAtLeast(0)
            val remaining=(totalIps-completedServices).coerceAtLeast(0)
            sniStatus.text="HTTPS: $totalIps | بررسی‌شده: $completedServices | SNI پیدا‌شده: $sniCount | بدون SNI معتبر: $noSni | باقی‌مانده: $remaining"
            drawRows()
        }
    }

    private fun discoverSniCandidates(host:String):List<String> {
        // Iran-focused SNI list only. No foreign fallback domains are tested.
        // Candidates are retained only when the proxy completes the existing TLS validation.
        return listOf(
            "divar.ir","www.divar.ir","cafebazaar.ir","www.cafebazaar.ir",
            "snapp.ir","www.snapp.ir","balad.ir","neshan.org","www.neshan.org",
            "digikala.com","www.digikala.com","aparat.com","www.aparat.com",
            "rubika.ir","www.rubika.ir","eitaa.com","www.eitaa.com","gap.im",
            "filimo.com","www.filimo.com","torob.com","www.torob.com",
            "zarinpal.com","www.zarinpal.com","sheypoor.com","www.sheypoor.com",
            "varzesh3.com","www.varzesh3.com","zoomit.ir","www.zoomit.ir",
            "irna.ir","www.irna.ir","isna.ir","www.isna.ir","tabnak.ir",
            "khabaronline.ir","tamin.ir","shaparak.ir","enamad.ir",
            "mci.ir","www.mci.ir","irancell.ir","www.irancell.ir",
            "tci.ir","bama.com","www.bama.com","jobinja.ir","www.jobinja.ir",
            "tebyan.net","my.gov.ir","www.my.gov.ir","digikala.net"
        ).distinct()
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
        connectTimeoutMs:Int=1500,
        readTimeoutMs:Int=3000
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
            if(!connectTo(outer,"www.cloudflare.com:443")) return null
            inner=(SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(outer,"www.cloudflare.com",443,true) as SSLSocket
            inner.soTimeout=readTimeoutMs
            inner.startHandshake()
            val request="GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: OnlyProxyChecker/2.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            inner.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
            inner.getOutputStream().flush()
            val responseHeader=header(inner)
            val target=InternationalTarget("www.cloudflare.com","/cdn-cgi/trace",200,"ip=")
            if(!validateInternationalResponse(responseHeader,inner,target)) return null
            Pair(((System.nanoTime()-started)/1_000_000).coerceAtLeast(1),1.0)
        } catch(_:Exception) { null }
        finally {
            try{inner?.close()}catch(_:Exception){}
            try{outer?.close()}catch(_:Exception){}
            try{raw?.close()}catch(_:Exception){}
        }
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
        val finalCount=sniFound.values.map { it.host }.distinct().size
        val total=sniTargetSnapshot.size
        val checked=sniTargetSnapshot.count { s ->
            completedSniChecks.contains(s.host+":"+s.port+":"+s.type+"|V3|DONE")
        }
        val noSni=(checked-finalCount).coerceAtLeast(0)
        sniStatus.text="پایان جست‌وجوی SNI | HTTPS: $total | بررسی‌شده: $checked | SNI پیدا‌شده: $finalCount | بدون SNI معتبر: $noSni"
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
                cell(line,r.host,1.7f,false);cell(line,r.port.toString(),0.85f,false)
                cell(line,r.type,1.0f,false);cell(line,r.sni,2.0f,false)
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