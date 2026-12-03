using System;
using System.Globalization;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class StringExtensionsTests
    {
        [TestMethod]
        public void SplitTrimsAndRemovesEmptyEntries()
        {
            CollectionAssert.AreEqual(new[] { 10, 20, 30 }, " 10 ; ; 20 , 30 ".Split(s => int.Parse(s, CultureInfo.InvariantCulture), ';', ','));
            Assert.IsEmpty(" ; , ".Split(s => int.Parse(s, CultureInfo.InvariantCulture), ';', ','));
        }

        [TestMethod]
        public void SplitPropagatesConverterFailure()
        {
            Assert.ThrowsExactly<FormatException>(() => "10,BAD".Split(s => int.Parse(s, CultureInfo.InvariantCulture), ','));
        }

        [TestMethod]
        public void JoinUsesSeparatorAndMaximumCount()
        {
            int[] values = { 1, 2, 3 };
            Assert.AreEqual("1, 2, 3", values.Join());
            Assert.AreEqual("1; 2", values.Join(';', 2));
            Assert.AreEqual("", values.Join(',', 0));
            Assert.AreEqual("", Array.Empty<int>().Join());
        }

        [TestMethod]
        public void JoinSkipsNullElements()
        {
            string?[] values = { "alpha", null, "beta" };
            Assert.AreEqual("alpha, beta", values.Join());
        }

        [TestMethod]
        [DataRow("0A:FF:01", "0AFF01")]
        [DataRow("00:ff", "00FF")]
        [DataRow("FE", "FE")]
        [DataRow(" 0a : fF ", "0AFF")]
        public void ParseColonHexAcceptsSupportedForms(string input, string expected)
        {
            CollectionAssert.AreEqual(Convert.FromHexString(expected), input.ParseColonHexString());
        }

        [TestMethod]
        [DataRow("GG:12")]
        [DataRow("1K")]
        [DataRow("FF::AA")]
        [DataRow("100")]
        [DataRow("FFFFFFFF")]
        [DataRow("")]
        [DataRow(":FF")]
        [DataRow("FF:")]
        public void ParseColonHexRejectsInvalidOrOutOfRangeValues(string input)
        {
            Assert.ThrowsExactly<ArgumentException>(() => input.ParseColonHexString());
        }
    }
}
