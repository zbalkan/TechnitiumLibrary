using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class CollectionExtensionsTests
    {
        [TestMethod]
        public void ShufflePreservesMultiplicity()
        {
            int[] values = { 1, 1, 2, 3, 5 };
            int[] original = (int[])values.Clone();
            values.Shuffle();
            CollectionAssert.AreEquivalent(original, values);
        }

        [TestMethod]
        public void ShuffleHandlesEmptyAndSingleton()
        {
            int[] empty = Array.Empty<int>();
            int[] singleton = { 42 };
            empty.Shuffle();
            singleton.Shuffle();
            Assert.IsEmpty(empty);
            CollectionAssert.AreEqual(new[] { 42 }, singleton);
        }

        [TestMethod]
        public void ConvertListPreservesOrderAndMapsValues()
        {
            IReadOnlyList<int> values = new ReadOnlyCollection<int>(new[] { 3, 1, 3 });
            CollectionAssert.AreEqual(new[] { 30, 10, 30 }, values.Convert(x => x * 10).ToArray());
        }

        [TestMethod]
        public void ConvertCollectionMapsAllValues()
        {
            IReadOnlyCollection<string> values = new[] { "A", "BB", "CCC" };
            CollectionAssert.AreEquivalent(new[] { 1, 2, 3 }, values.Convert(x => x.Length).ToArray());
        }

        [TestMethod]
        public void ConvertEmptyCollectionsDoesNotInvokeConverter()
        {
            IReadOnlyList<int> list = Array.Empty<int>();
            IReadOnlyCollection<int> collection = Array.Empty<int>();
            Func<int, int> convert = _ => throw new InvalidOperationException("Unexpected conversion");
            Assert.IsEmpty(list.Convert(convert));
            Assert.IsEmpty(collection.Convert(convert));
        }

        [TestMethod]
        public void ListEqualsComparesLengthOrderAndValues()
        {
            int[] values = { 1, 2, 3 };
            Assert.IsTrue(values.ListEquals(new[] { 1, 2, 3 }));
            Assert.IsFalse(values.ListEquals(new[] { 1, 2 }));
            Assert.IsFalse(values.ListEquals(new[] { 1, 9, 3 }));
            Assert.IsFalse(values.ListEquals(new[] { 3, 2, 1 }));
            Assert.IsFalse(values.ListEquals(null));
            Assert.IsFalse(global::TechnitiumLibrary.CollectionExtensions.ListEquals<int>(null, values));
            Assert.IsTrue(global::TechnitiumLibrary.CollectionExtensions.ListEquals<int>(null, null));
        }

        [TestMethod]
        public void ListEqualsHonoursCustomComparer()
        {
            string[] first = { "Alpha", "Beta" };
            string[] second = { "ALPHA", "BETA" };
            Assert.IsFalse(first.ListEquals(second));
            Assert.IsTrue(first.ListEquals(second, StringComparer.OrdinalIgnoreCase.Equals));
        }

        [TestMethod]
        public void HasSameItemsIgnoresOrderForDistinctElements()
        {
            int[] values = { 3, 1, 2 };
            Assert.IsTrue(values.HasSameItems(new[] { 2, 3, 1 }));
            Assert.IsFalse(values.HasSameItems(new[] { 1, 2, 4 }));
            Assert.IsFalse(values.HasSameItems(new[] { 1, 2 }));
            Assert.IsFalse(values.HasSameItems(null));
        }

        [TestMethod]
        public void ArrayHashIsConsistentForEquivalentInputs()
        {
            int[] first = { 10, 20, 30 };
            Assert.AreEqual(first.GetArrayHashCode(), new[] { 30, 10, 20 }.GetArrayHashCode());
            Assert.AreEqual(0, global::TechnitiumLibrary.CollectionExtensions.GetArrayHashCode<int>(null));
        }

        [TestMethod]
        public void InterleaveHandlesUnequalLengthsAndEmptyLists()
        {
            int[] first = { 1, 3, 5 };
            int[] second = { 2, 4 };
            CollectionAssert.AreEqual(new[] { 1, 2, 3, 4, 5 }, first.Interleave(second).ToArray());
            CollectionAssert.AreEqual(new[] { 2, 1, 4, 3, 5 }, second.Interleave(first).ToArray());
            CollectionAssert.AreEqual(first, first.Interleave(Array.Empty<int>()).ToArray());
            CollectionAssert.AreEqual(second, Array.Empty<int>().Interleave(second).ToArray());
            Assert.IsEmpty(Array.Empty<int>().Interleave(Array.Empty<int>()));
        }
    }
}
