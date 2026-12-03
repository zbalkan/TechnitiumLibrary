using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class TaskExtensionsTests
    {
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(10);

        [TestMethod]
        public async Task TimeoutAsyncPropagatesSuccessfulCompletion()
        {
            bool invoked = false;
            await TaskExtensions.TimeoutAsync(_ =>
            {
                invoked = true;
                return Task.CompletedTask;
            }, 5000).WaitAsync(TestLimit);
            Assert.IsTrue(invoked);
            Assert.AreEqual(42, await TaskExtensions.TimeoutAsync(_ => Task.FromResult(42), 5000).WaitAsync(TestLimit));
        }

        [TestMethod]
        public async Task TimeoutAsyncAwaitsAnIncompleteOperation()
        {
            TaskCompletionSource<int> operation = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task<int> execution = TaskExtensions.TimeoutAsync<int>(_ => operation.Task, Timeout.Infinite);
            try
            {
                Assert.IsFalse(execution.IsCompleted);
            }
            finally
            {
                operation.TrySetResult(42);
            }
            Assert.AreEqual(42, await execution.WaitAsync(TestLimit));
        }

        [TestMethod]
        public async Task TimeoutAsyncPropagatesFaultedTasks()
        {
            InvalidOperationException expected = new InvalidOperationException("operation failed");
            InvalidOperationException actual = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
                TaskExtensions.TimeoutAsync(_ => Task.FromException(expected), 5000).WaitAsync(TestLimit));
            Assert.AreSame(expected, actual);

            FormatException genericExpected = new FormatException("conversion failed");
            FormatException genericActual = await Assert.ThrowsExactlyAsync<FormatException>(() =>
                TaskExtensions.TimeoutAsync(_ => Task.FromException<int>(genericExpected), 5000).WaitAsync(TestLimit));
            Assert.AreSame(genericExpected, genericActual);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task TimeoutAsyncPropagatesFailureFromAnIncompleteOperation(bool generic)
        {
            TaskCompletionSource<int> operation = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            InvalidOperationException expected = new InvalidOperationException("asynchronous operation failed");
            Task execution = generic
                ? TaskExtensions.TimeoutAsync<int>(_ => operation.Task, Timeout.Infinite)
                : TaskExtensions.TimeoutAsync((Func<CancellationToken, Task>)(_ => operation.Task), Timeout.Infinite);
            try
            {
                Assert.IsFalse(execution.IsCompleted);
            }
            finally
            {
                operation.TrySetException(expected);
            }
            InvalidOperationException actual = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => execution.WaitAsync(TestLimit));
            Assert.AreSame(expected, actual);
        }

        [TestMethod]
        public async Task TimeoutAsyncPropagatesSynchronousDelegateFailure()
        {
            Func<CancellationToken, Task> operation = _ => throw new InvalidOperationException("delegate failed");
            Func<CancellationToken, Task<int>> generic = _ => throw new FormatException("delegate failed");
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => TaskExtensions.TimeoutAsync(operation, 5000).WaitAsync(TestLimit));
            await Assert.ThrowsExactlyAsync<FormatException>(() => TaskExtensions.TimeoutAsync(generic, 5000).WaitAsync(TestLimit));
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task TimeoutCancelsTheOperationToken(bool generic)
        {
            TaskCompletionSource<int> operation = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            CancellationToken observedToken = default;
            try
            {
                Task execution = generic
                    ? TaskExtensions.TimeoutAsync<int>(token => { observedToken = token; return operation.Task; }, 0)
                    : TaskExtensions.TimeoutAsync((Func<CancellationToken, Task>)(token => { observedToken = token; return operation.Task; }), 0);

                // WaitAsync is only a safety bound, not the exception under test.
                Task winner = await Task.WhenAny(execution, Task.Delay(TestLimit));
                Assert.AreSame(execution, winner, "TimeoutAsync did not finish within the test limit.");
                await Assert.ThrowsExactlyAsync<TimeoutException>(() => execution);
                Assert.IsTrue(observedToken.IsCancellationRequested);
            }
            finally
            {
                operation.TrySetResult(0);
            }
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task CallerCancellationIsPropagated(bool generic)
        {
            using CancellationTokenSource caller = new CancellationTokenSource();
            TaskCompletionSource<int> operation = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            CancellationToken observedToken = default;
            Task<int> Begin(CancellationToken token)
            {
                observedToken = token;
                started.TrySetResult();
                return operation.Task;
            }

            try
            {
                Task execution = generic
                    ? TaskExtensions.TimeoutAsync<int>(Begin, Timeout.Infinite, caller.Token)
                    : TaskExtensions.TimeoutAsync((Func<CancellationToken, Task>)Begin, Timeout.Infinite, caller.Token);
                await started.Task.WaitAsync(TestLimit);
                caller.Cancel();
                OperationCanceledException error = await Assert.ThrowsExactlyAsync<OperationCanceledException>(() => execution.WaitAsync(TestLimit));
                Assert.AreEqual(caller.Token, error.CancellationToken);
                Assert.IsTrue(observedToken.IsCancellationRequested);
            }
            finally
            {
                caller.Cancel();
                operation.TrySetResult(0);
            }
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task SyncWaitsForIncompleteTask(bool useValueTask)
        {
            TaskCompletionSource operation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task invocation = Task.Factory.StartNew(() =>
            {
                entered.TrySetResult();
                if (useValueTask)
                    new ValueTask(operation.Task).Sync();
                else
                    operation.Task.Sync();
                Assert.IsTrue(operation.Task.IsCompletedSuccessfully);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            try
            {
                await entered.Task.WaitAsync(TestLimit);
                // Observe that the call has not returned while its operation is incomplete.
                Task winner = await Task.WhenAny(invocation, Task.Delay(TimeSpan.FromMilliseconds(100)));
                Assert.AreNotSame(invocation, winner, "Sync returned before completion.");
            }
            finally
            {
                operation.TrySetResult();
                await invocation.WaitAsync(TestLimit);
            }
        }

        [TestMethod]
        public void SyncReturnsValuesAndPropagatesOriginalExceptions()
        {
            Assert.AreEqual(123, Task.FromResult(123).Sync());
            Assert.AreEqual(987, new ValueTask<int>(987).Sync());
            InvalidOperationException expected = new InvalidOperationException("operation failed");
            Assert.AreSame(expected, Assert.ThrowsExactly<InvalidOperationException>(() => Task.FromException(expected).Sync()));
            Assert.AreSame(expected, Assert.ThrowsExactly<InvalidOperationException>(() => Task.FromException<int>(expected).Sync()));
            Assert.AreSame(expected, Assert.ThrowsExactly<InvalidOperationException>(() => new ValueTask(Task.FromException(expected)).Sync()));
            Assert.AreSame(expected, Assert.ThrowsExactly<InvalidOperationException>(() => new ValueTask<int>(Task.FromException<int>(expected)).Sync()));
        }
    }
}
