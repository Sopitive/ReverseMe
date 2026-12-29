using System;
using System.Threading;

class Account { public string Name; public Account(string n) { Name = n; } }

static class Program
{
    static readonly Account A = new Account("A"), B = new Account("B");
    static readonly SemaphoreSlim Gate = new SemaphoreSlim(0);

    static void Transfer(Account from, Account to)
    {
        lock (from)
        {
            Thread.Sleep(300);   // both threads now hold their first lock
            lock (to) { Console.WriteLine("transferred"); }
        }
    }

    static void Main()
    {
        var t1 = new Thread(() => Transfer(A, B)) { Name = "transfer-AB" };
        var t2 = new Thread(() => Transfer(B, A)) { Name = "transfer-BA" };
        var t3 = new Thread(() => Gate.Wait()) { Name = "gate-waiter" };
        t1.Start(); t2.Start(); t3.Start();
        Console.WriteLine("deadlocking"); Console.Out.Flush();
        t1.Join();
    }
}
