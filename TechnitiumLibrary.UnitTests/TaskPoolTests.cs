using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class TaskPoolTests
    {
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(10);

        [TestMethod]
        public async Task QueuedTaskReceivesState()
        {
            using TaskPool pool = new TaskPool(queueSize: 10, maximumConcurrencyLevel: 1);
            object state = new object();
            TaskCompletionSource<object?> received = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
            Assert.IsTrue(pool.TryQueueTask(value => { received.TrySetResult(value); return Task.CompletedTask; }, state));
            Assert.AreSame(state, await received.Task.WaitAsync(TestLimit));
        }

        [TestMethod]
        public async Task TwoConsumersCanRunConcurrently()
        {
            using TaskPool pool = new TaskPool(queueSize: 3, maximumConcurrencyLevel: 2);
            TaskCompletionSource release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource bothStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource allFinished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int active = 0;
            int peak = 0;
            int finished = 0;
            object sync = new object();

            async Task Work(object? _)
            {
                lock (sync)
                {
                    active++;
                    peak = Math.Max(peak, active);
                    if (active == 2)
                        bothStarted.TrySetResult();
                }
                try
                {
                    await release.Task;
                }
                finally
                {
                    lock (sync)
                    {
                        active--;
                        if (++finished == 3)
                            allFinished.TrySetResult();
                    }
                }
            }

            try
            {
                Assert.IsTrue(pool.TryQueueTask(Work));
                Assert.IsTrue(pool.TryQueueTask(Work));
                await bothStarted.Task.WaitAsync(TestLimit);
                Assert.IsTrue(pool.TryQueueTask(Work));
                lock (sync)
                    Assert.AreEqual(2, active, "Two consumers must overlap while the gate is closed.");
            }
            finally
            {
                release.TrySetResult();
            }
            await allFinished.Task.WaitAsync(TestLimit);
            Assert.AreEqual(3, finished);
            Assert.AreEqual(2, peak, "The configured concurrency limit must not be exceeded.");
        }

        [TestMethod]
        public async Task FullBoundedQueueRejectsNewWork()
        {
            using TaskPool pool = new TaskPool(queueSize: 1, maximumConcurrencyLevel: 1);
            TaskCompletionSource started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource queued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            try
            {
                Assert.IsTrue(pool.TryQueueTask(async _ => { started.TrySetResult(); await release.Task; }));
                await started.Task.WaitAsync(TestLimit);
                Assert.IsTrue(pool.TryQueueTask(_ => { queued.TrySetResult(); return Task.CompletedTask; }));
                Assert.IsFalse(pool.TryQueueTask(_ => Task.CompletedTask));
            }
            finally
            {
                release.TrySetResult();
            }
            await queued.Task.WaitAsync(TestLimit);
        }

        [TestMethod]
        public async Task UnboundedQueueAcceptsPendingWork()
        {
            using TaskPool pool = new TaskPool(queueSize: -1, maximumConcurrencyLevel: 1);
            TaskCompletionSource release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            const int count = 16;
            int[] executions = new int[count];
            try
            {
                for (int i = 0; i < count; i++)
                {
                    int index = i;
                    Assert.IsTrue(pool.TryQueueTask(async _ =>
                    {
                        await release.Task;
                        Interlocked.Increment(ref executions[index]);
                    }));
                }
                // A single consumer processes the sentinel after all preceding work.
                Assert.IsTrue(pool.TryQueueTask(_ => { finished.TrySetResult(); return Task.CompletedTask; }));
            }
            finally
            {
                release.TrySetResult();
            }
            await finished.Task.WaitAsync(TestLimit);
            for (int i = 0; i < count; i++)
                Assert.AreEqual(1, executions[i], $"Callback {i} must execute exactly once.");
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(-1)]
        public void DefaultConcurrencyUsesProcessorCount(int configured)
        {
            using TaskPool pool = new TaskPool(queueSize: 10, maximumConcurrencyLevel: configured);
            Assert.AreEqual(Environment.ProcessorCount, pool.MaximumConcurrencyLevel);
            Assert.AreEqual(10, pool.QueueSize);
        }

        [TestMethod]
        public void DisposedPoolRejectsNewWorkAndSupportsRepeatedDisposal()
        {
            using TaskPool pool = new TaskPool(queueSize: 1, maximumConcurrencyLevel: 1);
            pool.Dispose();
            Assert.IsFalse(pool.TryQueueTask(_ => Task.CompletedTask));
            pool.Dispose();
            Assert.IsFalse(pool.TryQueueTask(_ => Task.CompletedTask));
        }
    }
}
