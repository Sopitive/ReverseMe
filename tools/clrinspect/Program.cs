// rmclr -- the managed-runtime view of a live .NET (CoreCLR) process: threads, managed stacks, held monitors, who waits
// for whom, and deadlock cycles. Native tools (gdb, reverseme's ptrace agent) see only native frames and futexes; a
// managed `lock` deadlock needs the runtime's own bookkeeping, which this reads through the target's DAC (ClrMD).
//
//   rmclr.exe (--pid N | --name Prog.exe [--near-start UNIX_SECONDS] | --dump file.dmp) [--out file.json] [--frames N] [--no-suspend] [--dac path\mscordaccore.dll]
//
// Run it where the target's Win32 view lives: on Windows, or under the SAME Wine (same wineserver / prefix) as the
// target -- `reverseme clr` does that. Output: one JSON document (stdout, or --out). Exit 0 = ok, 2 = usage, 3 = no
// such process, 4 = no CLR in it, 5 = attach / DAC failure.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

static class Program
{
    sealed class Opt { public int Pid; public string Name, Out, Dac; public int Frames = 40; public bool Suspend = true; public double NearStart; public string DumpPath; }

    static int Main(string[] args)
    {
        var o = new Opt();
        for (int i = 0; i < args.Length; ++i)
        {
            string a = args[i], v = i + 1 < args.Length ? args[i + 1] : null;
            switch (a)
            {
                case "--pid": o.Pid = int.Parse(v); ++i; break;
                case "--name": o.Name = v; ++i; break;
                case "--out": o.Out = v; ++i; break;
                case "--dac": o.Dac = v; ++i; break;
                case "--frames": o.Frames = int.Parse(v); ++i; break;
                case "--no-suspend": o.Suspend = false; break;
                case "--dump": o.DumpPath = v; ++i; break;
                case "--near-start": o.NearStart = double.Parse(v, System.Globalization.CultureInfo.InvariantCulture); ++i; break;
                default: Console.Error.WriteLine("usage: rmclr (--pid N | --name Prog.exe [--near-start UNIX_SECONDS] | --dump file.dmp) [--out f.json] [--frames N] [--no-suspend] [--dac path]"); return 2;
            }
        }
        if (o.Pid == 0 && o.Name == null && o.DumpPath == null) { Console.Error.WriteLine("rmclr: --pid, --name or --dump"); return 2; }
        var sb = new MemoryStream();
        int rc;
        using (var w = new Utf8JsonWriter(sb, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            rc = Run(o, w);
        string json = Encoding.UTF8.GetString(sb.ToArray());
        if (o.Out != null) File.WriteAllText(o.Out, json); else Console.Out.Write(json);
        return rc;
    }

    static int Fail(Utf8JsonWriter w, int code, string why)
    {
        w.WriteStartObject(); w.WriteString("error", why); w.WriteNumber("code", code); w.WriteEndObject();
        Console.Error.WriteLine("rmclr: " + why);
        return code;
    }

    // What a thread is blocked in, from its top managed frames (the runtime's helper frames name the call)
    static (string kind, string at) Classify(List<ClrStackFrame> fr)
    {
        // two passes over the top frames: what the CODE waits on (SemaphoreSlim, a Task, Join, ...) before the primitive
        // it waits with underneath (SemaphoreSlim.Wait sits in Monitor.Wait; Task.Wait in a ManualResetEventSlim)
        var top = fr.Take(16).Select(f => (m: f.Method != null ? f.Method.Type?.Name + "." + f.Method.Name : f.FrameName ?? "",
                                           s: (f.Method?.Signature ?? "") + " " + (f.FrameName ?? ""))).ToList();
        (string, string[])[] high = {
            ("semaphoreslim", new[] { "SemaphoreSlim.Wait" }),
            ("rwlockslim", new[] { "ReaderWriterLockSlim" }),
            ("task-wait", new[] { "Task.Wait", "Task.InternalWait", "SpinThenBlockingWait", "TaskAwaiter.GetResult", "Task`1.get_Result", "GetResultCore" }),
            ("thread-join", new[] { "Thread.Join" }),
            ("ui-message-loop", new[] { "Dispatcher.PushFrame", "ComponentDispatcher", "GetMessageW", "Application.Run" }),
            ("event-slim", new[] { "ManualResetEventSlim.Wait", "CountdownEvent.Wait", "Barrier.SignalAndWait" }),
        };
        (string, string[])[] low = {
            ("monitor-wait", new[] { "Monitor.Wait", "Monitor.ObjWait" }),
            ("monitor-enter", new[] { "Monitor.Enter", "Monitor.ReliableEnter", "Monitor.TryEnter", "JIT_MonEnter", "Lock.Enter", "Lock.TryEnter" }),
            ("waithandle", new[] { "WaitHandle.Wait", "WaitOneCore", "WaitMultiple" }),
            ("sleep", new[] { "Thread.Sleep", "SleepInternal" }),
        };
        foreach (var pass in new[] { high, low })
            foreach (var f in top)
                foreach (var (kind, pats) in pass)
                    if (pats.Any(p => f.s.Contains(p) || f.m.Contains(p))) return (kind, f.m);
        return ("", "");
    }

    // the ClrThreadState flags that are set, by name (the enum's ToString prints a bare number for unnamed combinations)
    static string States(ClrThreadState st)
    {
        var on = Enum.GetValues(typeof(ClrThreadState)).Cast<ClrThreadState>().Where(f => (int)f != 0 && ((int)st & (int)f) == (int)f)
                     .Select(f => f.ToString().Replace("TS_", "")).Distinct().ToList();
        return on.Count == 0 ? "0x" + ((int)st).ToString("X") : string.Join("|", on);
    }

    static string Frame(ClrStackFrame f)
    {
        if (f.Method != null) return f.Method.Signature ?? (f.Method.Type?.Name + "." + f.Method.Name);
        return "[" + (f.FrameName ?? f.Kind.ToString()) + "]";
    }

    static int Run(Opt o, Utf8JsonWriter w)
    {
        int pid = o.Pid;
        if (o.DumpPath == null && pid == 0)
        {
            string n = Path.GetFileNameWithoutExtension(o.Name);
            var ps = Process.GetProcessesByName(n);
            if (ps.Length == 0)
            {   // name what this wineserver CAN see: an empty or foreign list means rmclr runs beside another wineserver
                string seen = "";
                try { seen = string.Join(", ", Process.GetProcesses().Select(p => p.ProcessName + ":" + p.Id).OrderBy(x => x)); } catch { }
                return Fail(w, 3, "no process named " + o.Name + " (this session sees: " + seen + ")");
            }
            DateTime St(Process p) { try { return p.StartTime.ToUniversalTime(); } catch { return DateTime.MinValue; } }
            if (o.NearStart > 0)
            {   // several instances: the one that started when the Linux process did (`reverseme clr` passes its start time)
                var want = DateTime.UnixEpoch.AddSeconds(o.NearStart);
                pid = ps.OrderBy(p => Math.Abs((St(p) - want).TotalSeconds)).First().Id;
            }
            else
            {
                if (ps.Length > 1) Console.Error.WriteLine("rmclr: " + ps.Length + " processes named " + o.Name + "; using the newest (pass --pid for another): "
                                                          + string.Join(", ", ps.Select(p => p.Id)));
                pid = ps.OrderByDescending(St).First().Id;
            }
        }
        DataTarget dt;
        if (o.DumpPath != null)
        {   // a minidump (`reverseme dump` writes them natively, without the target's Wine)
            try { dt = DataTarget.LoadDump(o.DumpPath); }
            catch (Exception e) { return Fail(w, 5, "load dump " + o.DumpPath + ": " + e.Message); }
            o.Suspend = false;
        }
        else
        {
            try { dt = DataTarget.AttachToProcess(pid, o.Suspend); }
            catch (Exception e) { return Fail(w, 5, "attach to " + pid + ": " + e.Message); }
        }
        using (dt)
        {
            if (dt.ClrVersions.Length == 0) return Fail(w, 4, "process " + pid + " has no CoreCLR / CLR loaded");
            ClrInfo clr = dt.ClrVersions[0];
            ClrRuntime rt;
            try { rt = o.Dac != null ? clr.CreateRuntime(o.Dac) : clr.CreateRuntime(); }
            catch (Exception e) { return Fail(w, 5, "DAC for CLR " + clr.Version + ": " + e.Message + " (pass --dac <mscordaccore.dll of that runtime>)"); }
            using (rt)
            {
                var heap = rt.Heap;
                var threads = rt.Threads.Where(t => t.IsAlive).ToList();
                var byAddr = threads.ToDictionary(t => t.Address);
                // managed thread names (System.Threading.Thread._name, keyed by _managedThreadId): one heap walk
                var names = new Dictionary<int, string>();
                try
                {
                    foreach (var obj in heap.EnumerateObjects())
                    {
                        if (obj.Type?.Name != "System.Threading.Thread") continue;
                        try { int id = obj.ReadField<int>("_managedThreadId"); var n = obj.ReadObjectField("_name"); if (n.IsValid && !n.IsNull) names[id] = n.AsString(); } catch { }
                    }
                }
                catch { }
                string Tid(ClrThread t) => t == null ? "?" : "#" + t.ManagedThreadId + (names.TryGetValue(t.ManagedThreadId, out var nm) ? " \"" + nm + "\"" : "") + " (os " + t.OSThreadId + ")";

                // held monitors: inflated (sync blocks) ...
                var held = new Dictionary<ulong, (ClrThread owner, int rec, int waiters, string type)>();
                foreach (var b in heap.EnumerateSyncBlocks())
                {
                    if (!b.IsMonitorHeld) continue;
                    byAddr.TryGetValue(b.HoldingThreadAddress, out var owner);
                    held[b.Object] = (owner, b.RecursionCount, b.WaitingThreadCount, heap.GetObjectType(b.Object)?.Name ?? "?");
                }
                // ... and thin locks (uncontended `lock`s live in the object header) of objects some stack holds
                var frames = new Dictionary<ClrThread, List<ClrStackFrame>>();
                var roots = new Dictionary<ClrThread, List<(ulong slot, ulong obj)>>();
                foreach (var t in threads)
                {
                    try { frames[t] = t.EnumerateStackTrace(false, o.Frames).ToList(); } catch { frames[t] = new List<ClrStackFrame>(); }
                    var rl = new List<(ulong, ulong)>();
                    try { foreach (var r in t.EnumerateStackRoots()) if (r.Object.IsValid) rl.Add((r.Address, r.Object.Address)); } catch { }
                    rl = rl.GroupBy(r => r.Item2).Select(g => g.OrderBy(r => r.Item1).First()).ToList();
                    roots[t] = rl;
                    foreach (var (_, obj) in rl)
                    {
                        if (held.ContainsKey(obj)) continue;
                        try { var tl = heap.GetObject(obj).GetThinLock(); if (tl != null && tl.Thread != null) held[obj] = (tl.Thread, tl.Recursion, 0, heap.GetObjectType(obj)?.Name ?? "?"); } catch { }
                    }
                }
                // who waits for whom: a thread blocked entering a monitor waits for the held monitor its stack references
                // nearest its top (the object it passed to Monitor.Enter), when another thread holds it
                var edges = new List<(ClrThread waiter, ClrThread owner, ulong obj, string why)>();
                var cls = threads.ToDictionary(t => t, t => Classify(frames[t]));
                foreach (var t in threads)
                {
                    if (cls[t].kind != "monitor-enter") continue;
                    var cand = roots[t].Where(r => held.TryGetValue(r.obj, out var h) && h.owner != null && h.owner != t).OrderBy(r => r.slot).ToList();
                    if (cand.Count == 0) continue;
                    var c = cand[0];
                    edges.Add((t, held[c.obj].owner, c.obj, cand.Count > 1 ? "nearest of " + cand.Count + " held monitors on its stack" : "the held monitor on its stack"));
                }
                // cycles in the wait-for graph
                var next = edges.GroupBy(e => e.waiter).ToDictionary(g => g.Key, g => g.First());
                var cycles = new List<List<(ClrThread waiter, ClrThread owner, ulong obj, string why)>>();
                var seenInCycle = new HashSet<ClrThread>();
                foreach (var start in next.Keys)
                {
                    var path = new List<ClrThread>(); var cur = start;
                    while (cur != null && next.ContainsKey(cur) && !path.Contains(cur)) { path.Add(cur); cur = next[cur].owner; }
                    if (cur == null || !path.Contains(cur) || seenInCycle.Contains(cur)) continue;
                    var cyc = new List<(ClrThread, ClrThread, ulong, string)>(); var x = cur;
                    do { cyc.Add(next[x]); seenInCycle.Add(x); x = next[x].owner; } while (x != cur);
                    cycles.Add(cyc);
                }

                w.WriteStartObject();
                w.WriteNumber("pid", o.DumpPath != null ? (int)(dt.DataReader.ProcessId) : pid);
                if (o.DumpPath != null) w.WriteString("dump", o.DumpPath);
                w.WriteString("clr", clr.Flavor + " " + clr.Version);
                w.WriteBoolean("suspended", o.Suspend);
                w.WriteStartArray("deadlocks");
                foreach (var c in cycles)
                {
                    w.WriteStartArray();
                    foreach (var e in c)
                    {
                        w.WriteStartObject();
                        w.WriteString("thread", Tid(e.waiter)); w.WriteString("waits_for", Tid(e.owner));
                        w.WriteString("lock", "0x" + e.obj.ToString("X")); w.WriteString("lock_type", held[e.obj].type);
                        w.WriteString("at", cls[e.waiter].at);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                }
                w.WriteEndArray();
                w.WriteStartArray("waits");
                foreach (var e in edges)
                {
                    w.WriteStartObject();
                    w.WriteString("thread", Tid(e.waiter)); w.WriteString("waits_for", Tid(e.owner));
                    w.WriteString("lock", "0x" + e.obj.ToString("X")); w.WriteString("lock_type", held[e.obj].type); w.WriteString("how", e.why);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("locks");
                foreach (var kv in held)
                {
                    w.WriteStartObject();
                    w.WriteString("object", "0x" + kv.Key.ToString("X")); w.WriteString("type", kv.Value.type);
                    w.WriteString("owner", Tid(kv.Value.owner)); w.WriteNumber("recursion", kv.Value.rec); w.WriteNumber("waiters", kv.Value.waiters);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("threads");
                foreach (var t in threads)
                {
                    w.WriteStartObject();
                    w.WriteNumber("managed_id", t.ManagedThreadId); w.WriteNumber("os_id", t.OSThreadId);
                    if (names.TryGetValue(t.ManagedThreadId, out var tn)) w.WriteString("name", tn);
                    w.WriteString("state", States(t.State));
                    if (t.LockCount != uint.MaxValue) w.WriteNumber("locks_held", t.LockCount);
                    if (t.IsFinalizer) w.WriteBoolean("finalizer", true);
                    if (t.IsGc) w.WriteBoolean("gc", true);
                    if (cls[t].kind != "") { w.WriteString("blocked", cls[t].kind); w.WriteString("blocked_at", cls[t].at); }
                    var ex = t.CurrentException;
                    if (ex != null) w.WriteString("exception", ex.Type?.Name + ": " + ex.Message);
                    w.WriteStartArray("owns");
                    foreach (var kv in held.Where(h => h.Value.owner == t)) w.WriteStringValue("0x" + kv.Key.ToString("X") + " " + kv.Value.type);
                    w.WriteEndArray();
                    w.WriteStartArray("stack");
                    foreach (var f in frames[t]) w.WriteStringValue(Frame(f));
                    w.WriteEndArray();
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }
        }
        return 0;
    }
}
