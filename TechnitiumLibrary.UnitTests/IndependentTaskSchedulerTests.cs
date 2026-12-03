using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class IndependentTaskSchedulerTests
    {
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan WorkerLimit = TimeSpan.FromSeconds(20);

        [TestMethod]
        public async Task ScheduledTaskRunsOnTheRequestedScheduler()
        {
            using IndependentTaskScheduler scheduler = new IndependentTaskScheduler(1);
            Task<TaskScheduler> task = Task.Factory.StartNew(() => TaskScheduler.Current, CancellationToken.None, TaskCreationOptions.None, scheduler);
            Assert.AreSame(scheduler, await task.WaitAsync(TestLimit));
            Assert.AreEqual(1, scheduler.MaximumConcurrencyLevel);
        }

        [TestMethod]
        public async Task TwoSchedulerWorkersExecuteSimultaneously()
        {
            using IndependentTaskScheduler scheduler = new IndependentTaskScheduler(2);
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            TaskCompletionSource bothStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int running = 0;

            void Work()
            {
                if (Interlocked.Increment(ref running) == 2)
                    bothStarted.TrySetResult();
                try
                {
                    if (!release.Wait(WorkerLimit))
                        throw new TimeoutException("The test did not release its workers.");
                }
                finally
                {
                    Interlocked.Decrement(ref running);
                }
            }

            Task first = Task.Factory.StartNew(Work, CancellationToken.None, TaskCreationOptions.None, scheduler);
            Task second = Task.Factory.StartNew(Work, CancellationToken.None, TaskCreationOptions.None, scheduler);
            try
            {
                await bothStarted.Task.WaitAsync(TestLimit);
                Assert.AreEqual(2, Volatile.Read(ref running));
            }
            finally
            {
                release.Set();
                await Task.WhenAll(first, second).WaitAsync(TestLimit);
            }
        }

        [TestMethod]
        public async Task LongRunningTaskExecutesWhileOrdinaryWorkerIsOccupied()
        {
            using IndependentTaskScheduler scheduler = new IndependentTaskScheduler(1);
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            TaskCompletionSource<int> ordinaryStarted = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task ordinary = Task.Factory.StartNew(() =>
            {
                ordinaryStarted.TrySetResult(Environment.CurrentManagedThreadId);
                if (!release.Wait(WorkerLimit))
                    throw new TimeoutException("The test did not release its worker.");
            }, CancellationToken.None, TaskCreationOptions.None, scheduler);
            Task<int>? dedicated = null;
            try
            {
                int ordinaryThread = await ordinaryStarted.Task.WaitAsync(TestLimit);
                dedicated = Task.Factory.StartNew(() => Environment.CurrentManagedThreadId, CancellationToken.None, TaskCreationOptions.LongRunning, scheduler);
                Assert.AreNotEqual(ordinaryThread, await dedicated.WaitAsync(TestLimit));
                Assert.IsFalse(ordinary.IsCompleted);
            }
            finally
            {
                release.Set();
                await ordinary.WaitAsync(TestLimit);
                if (dedicated is not null)
                    await dedicated.WaitAsync(TestLimit);
            }
        }

        [TestMethod]
        public async Task NestedSynchronousTaskExecutesInlineWhenOnlyOneWorkerIsAvailable()
        {
            using IndependentTaskScheduler scheduler = new IndependentTaskScheduler(2);
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            using CancellationTokenSource childCancellation = new CancellationTokenSource();
            TaskCompletionSource occupied = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task blocker = Task.Factory.StartNew(() =>
            {
                occupied.TrySetResult();
                if (!release.Wait(WorkerLimit))
                    throw new TimeoutException("The test did not release its worker.");
            }, CancellationToken.None, TaskCreationOptions.None, scheduler);
            Task? driver = null;
            try
            {
                await occupied.Task.WaitAsync(TestLimit);
                driver = Task.Factory.StartNew(() =>
                {
                    int workerThread = Environment.CurrentManagedThreadId;
                    Task<int> child = new Task<int>(() => Environment.CurrentManagedThreadId, childCancellation.Token);
                    child.RunSynchronously(scheduler);
                    Assert.AreEqual(workerThread, child.GetAwaiter().GetResult());
                }, CancellationToken.None, TaskCreationOptions.None, scheduler);
                await driver.WaitAsync(TestLimit);
            }
            finally
            {
                // Free the other worker even if the inline path regresses, so a queued
                // child cannot leave the test's scheduler permanently deadlocked.
                release.Set();
                try
                {
                    await blocker.WaitAsync(TestLimit);
                    if (driver is not null)
                        await driver.WaitAsync(TestLimit);
                }
                finally
                {
                    childCancellation.Cancel();
                }
            }
        }

        [TestMethod]
        public async Task SynchronousTaskFromOutsideDoesNotExecuteOnCallingThread()
        {
            using IndependentTaskScheduler scheduler = new IndependentTaskScheduler(1);
            using CancellationTokenSource childCancellation = new CancellationTokenSource();
            Task driver = Task.Factory.StartNew(() =>
            {
                int callingThread = Environment.CurrentManagedThreadId;
                Task<(int Thread, TaskScheduler Scheduler)> child = new Task<(int, TaskScheduler)>(() =>
                    (Environment.CurrentManagedThreadId, TaskScheduler.Current), childCancellation.Token);
                child.RunSynchronously(scheduler);
                (int thread, TaskScheduler actual) = child.GetAwaiter().GetResult();
                Assert.AreNotEqual(callingThread, thread);
                Assert.AreSame(scheduler, actual);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                await driver.WaitAsync(TestLimit);
            }
            finally
            {
                childCancellation.Cancel();
            }
        }

        [TestMethod]
        public void RequestedConcurrencyAndRepeatedDisposalAreSupported()
        {
            using IndependentTaskScheduler scheduler = new IndependentTaskScheduler(3);
            Assert.AreEqual(3, scheduler.MaximumConcurrencyLevel);
            scheduler.Dispose();
            scheduler.Dispose();
        }
    }
}
