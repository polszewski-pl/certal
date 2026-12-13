using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
public static class WitnessJob {
  [StructLayout(LayoutKind.Sequential)]
  struct Basic {
    public long ProcessTime, JobTime;
    public uint Flags;
    public UIntPtr MinSet, MaxSet;
    public uint ActiveLimit;
    public UIntPtr Affinity;
    public uint Priority, Schedule;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct Extended {
    public Basic Limits;
    public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
    public UIntPtr ProcessLimit, JobLimit, PeakProcess, PeakJob;
  }
  [DllImport("kernel32.dll")] static extern IntPtr CreateJobObjectW(IntPtr attrs, IntPtr name);
  [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int kind, ref Extended data, uint length);
  [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [StructLayout(LayoutKind.Sequential)]
  struct Accounting {
    public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
    public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
  }
  [DllImport("kernel32.dll")] static extern bool QueryInformationJobObject(IntPtr job, int kind, out Accounting data, uint length, IntPtr returned);
  public static int Main() {
    try {
      string marker = Console.ReadLine();
      if (marker == null) return 250;
      Stopwatch clock = null;
      if (marker.StartsWith("T", StringComparison.Ordinal)) {
        Console.Error.Write(marker + ":ready;");
        clock = Stopwatch.StartNew();
      }
      return Run(clock, marker);
    } catch (Exception) {
      // Reserved launcher failure. Never start a command outside the job.
      return 250;
    }
  }

  static int Run(Stopwatch clock, string marker) {
    IntPtr job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
    Extended settings = new Extended();
    settings.Limits.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if (job == IntPtr.Zero ||
        !SetInformationJobObject(job, 9, ref settings, (uint)Marshal.SizeOf(settings)) ||
        !AssignProcessToJobObject(job, Process.GetCurrentProcess().Handle)) return 250;
    string home = Directory.GetCurrentDirectory();
    while (marker != null) {
      int code = Execute(Console.In, clock, marker);
      Directory.SetCurrentDirectory(home);
      // A detached descendant may still hold a pipe. In that case exiting closes
      // the only Job handle and the caller waits for the actual process exit.
      // WaitForExit can precede the job's process count update. Recheck only
      // accounting, never the command, and stay inside the original deadline.
      var drain = Stopwatch.StartNew();
      int rechecks = 0;
      while (true) {
        Accounting stats;
        if (!QueryInformationJobObject(job, 1, out stats, (uint)Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero)) return code;
        if (stats.ActiveProcesses == 1) break;
        if (drain.ElapsedMilliseconds >= 25) return code;
        System.Threading.Thread.Sleep(1);
        rechecks++;
      }
      if (clock != null) Console.Error.Write(marker + ":rechecks:" + rechecks + ";");
      Console.Out.Write(marker + ":end;");
      Console.Error.Write(marker + ":exit:" + code + ";");
      marker = Console.ReadLine();
      clock = marker != null && marker.StartsWith("T") ? Stopwatch.StartNew() : null;
    }
    return 0;
  }
  static int Execute(TextReader input, Stopwatch clock, string marker) {
    Directory.SetCurrentDirectory(Encoding.UTF8.GetString(Convert.FromBase64String(input.ReadLine())));
    string exe = Encoding.UTF8.GetString(Convert.FromBase64String(input.ReadLine()));
    string args = Encoding.UTF8.GetString(Convert.FromBase64String(input.ReadLine()));
    byte[] data = Convert.FromBase64String(input.ReadLine());
    var start = new ProcessStartInfo(exe, args);
    start.UseShellExecute = false;
    start.RedirectStandardInput = true;
    start.CreateNoWindow = true;
    using (var child = Process.Start(start)) {
      if (clock != null) Console.Error.Write(marker + ":launched:" + clock.ElapsedMilliseconds + ";");
      try {
        using (var stdin = child.StandardInput.BaseStream) { stdin.Write(data, 0, data.Length); }
      } catch (IOException) { /* A checker may finish without reading its input. */ }
      child.WaitForExit();
      if (clock != null) Console.Error.Write(marker + ":exited:" + clock.ElapsedMilliseconds + ";");
      return child.ExitCode;
    }
  }
}
