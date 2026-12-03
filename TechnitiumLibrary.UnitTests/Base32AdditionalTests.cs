using System;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class Base32AdditionalTests
    {
        [TestMethod]
        public void BinaryFixtureMatchesIndependentEncodings()
        {
            byte[] bytes = Convert.FromBase64String("HgxBl1kJ4souh+ELRIHm/x8yTc/cgjDmiCNyJR/NJfs=");
            const string standard = "DYGEDF2ZBHRMULUH4EFUJAPG74PTETOP3SBDBZUIENZCKH6NEX5Q====";
            const string hex = "3O6435QP17HCKBK7S45K90F6VSFJ4JEFRI131PK84DP2A7UD4NTG====";

            Assert.AreEqual(standard, Base32.ToBase32String(bytes));
            Assert.AreEqual(hex, Base32.ToBase32HexString(bytes));
            Assert.AreEqual(standard.TrimEnd('='), Base32.ToBase32String(bytes, true));
            Assert.AreEqual(hex.TrimEnd('='), Base32.ToBase32HexString(bytes, true));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32String(standard));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32HexString(hex));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32String(standard.TrimEnd('=')));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32HexString(hex.TrimEnd('=')));
        }

        [TestMethod]
        [DataRow("10")]
        [DataRow("test130")]
        [DataRow("test")]
        [DataRow("8")]
        [DataRow("0")]
        [DataRow("=")]
        [DataRow("Tere, maailm! äöüõ")]
        public void Utf8InputRoundTrips(string input)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(input);
            foreach (bool skipPadding in new[] { false, true })
            {
                CollectionAssert.AreEqual(bytes, Base32.FromBase32String(Base32.ToBase32String(bytes, skipPadding)));
                CollectionAssert.AreEqual(bytes, Base32.FromBase32HexString(Base32.ToBase32HexString(bytes, skipPadding)));
            }
        }

        // The existing decoder deliberately rejects these padding counts.
        // Do not constrain other non-canonical input forms without a protocol contract.
        [TestMethod]
        [DataRow("ABCDEF==")]
        [DataRow("ABC=====")]
        public void UnsupportedPaddingCountsAreRejected(string input)
        {
            Assert.ThrowsExactly<ArgumentException>(() => Base32.FromBase32String(input));
            Assert.ThrowsExactly<ArgumentException>(() => Base32.FromBase32HexString(input));
        }
    }
}
