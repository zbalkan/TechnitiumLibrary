using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class JsonExtensionsTests
    {
        private static JsonElement Parse(string input)
        {
            using JsonDocument document = JsonDocument.Parse(input);
            return document.RootElement.Clone();
        }

        [TestMethod]
        public void GetArrayReadsRootArrayAndNull()
        {
            CollectionAssert.AreEqual(new[] { "a", "b" }, Parse("[\"a\",\"b\"]").GetArray());
            Assert.IsEmpty(Parse("[]").GetArray()!);
            Assert.IsNull(Parse("null").GetArray());
            Assert.ThrowsExactly<InvalidOperationException>(() => Parse("42").GetArray());
        }

        [TestMethod]
        public void ReadArrayHandlesPresentNullEmptyAndMissingProperties()
        {
            JsonElement json = Parse("""{"values":["a","b"],"empty":[],"nothing":null,"invalid":123}""");
            CollectionAssert.AreEqual(new[] { "a", "b" }, json.ReadArray("values"));
            Assert.IsEmpty(json.ReadArray("empty")!);
            Assert.IsNull(json.ReadArray("nothing"));
            Assert.ThrowsExactly<KeyNotFoundException>(() => json.ReadArray("missing"));
            Assert.ThrowsExactly<InvalidOperationException>(() => json.ReadArray("invalid"));
            Assert.IsTrue(json.TryReadArray("nothing", out string[]? nothing));
            Assert.IsNull(nothing);
            Assert.IsFalse(json.TryReadArray("missing", out string[]? missing));
            Assert.IsNull(missing);
        }

        [TestMethod]
        public void ReadArrayConvertersHandleStringAndElementInputs()
        {
            JsonElement json = Parse("""{"strings":["1","2","3"],"numbers":[4,5],"bad":["bad"]}""");
            Func<string, int> fromString = s => int.Parse(s, CultureInfo.InvariantCulture);
            Func<JsonElement, int> fromElement = el => el.GetInt32();
            CollectionAssert.AreEqual(new[] { 1, 2, 3 }, json.ReadArray("strings", fromString));
            CollectionAssert.AreEqual(new[] { 4, 5 }, json.ReadArray("numbers", fromElement));
            Assert.IsTrue(json.TryReadArray("strings", fromString, out int[]? strings));
            CollectionAssert.AreEqual(new[] { 1, 2, 3 }, strings);
            Assert.IsTrue(json.TryReadArray("numbers", fromElement, out int[]? numbers));
            CollectionAssert.AreEqual(new[] { 4, 5 }, numbers);
            Assert.IsFalse(json.TryReadArray("missing", fromString, out int[]? missing));
            Assert.IsNull(missing);
            Assert.ThrowsExactly<FormatException>(() => json.ReadArray("bad", fromString));
        }

        [TestMethod]
        public void ArraySetRemovesDuplicateValues()
        {
            JsonElement json = Parse("""{"values":["a","b","a"]}""");
            HashSet<string>? set = json.ReadArrayAsSet("values");
            Assert.IsNotNull(set);
            Assert.IsTrue(set.SetEquals(new[] { "a", "b" }));
            Assert.IsTrue(json.TryReadArrayAsSet("values", out HashSet<string>? present));
            Assert.IsNotNull(present);
            Assert.IsTrue(present.SetEquals(set));
            Assert.IsFalse(json.TryReadArrayAsSet("missing", out HashSet<string>? missing));
            Assert.IsNull(missing);
        }

        [TestMethod]
        public void ArrayMapConvertsPairs()
        {
            JsonElement json = Parse("""{"values":[{"k":"x","v":1},{"k":"y","v":2}]}""");
            Func<JsonElement, Tuple<string, int>> map = el => Tuple.Create(el.GetProperty("k").GetString()!, el.GetProperty("v").GetInt32());
            Dictionary<string, int>? result = json.ReadArrayAsMap("values", map);
            Assert.IsNotNull(result);
            Assert.HasCount(2, result);
            Assert.AreEqual(1, result["x"]);
            Assert.AreEqual(2, result["y"]);
            Assert.IsTrue(json.TryReadArrayAsMap("values", map, out Dictionary<string, int>? present));
            Assert.IsNotNull(present);
            Assert.AreEqual(2, present["y"]);
            Assert.IsFalse(json.TryReadArrayAsMap("missing", map, out Dictionary<string, int>? missing));
            Assert.IsNull(missing);
        }

        [TestMethod]
        public void ArrayMapCanSkipUnmappedItems()
        {
            JsonElement json = Parse("""{"values":[1,2]}""");
            // The implementation explicitly permits a null mapping result to skip an item.
            Dictionary<int, int>? result = json.ReadArrayAsMap<int, int>("values", el => el.GetInt32() == 1 ? null! : Tuple.Create(2, 20));
            Assert.IsNotNull(result);
            Assert.HasCount(1, result);
            Assert.AreEqual(20, result[2]);
        }

        [TestMethod]
        public void ObjectMapConvertsPropertyNamesAndValues()
        {
            JsonElement json = Parse("""{"values":{"x":1,"y":2,"skip":3}}""");
            Dictionary<string, int> result = json.ReadObjectAsMap<string, int>("values", (name, el) => name == "skip" ? null : Tuple.Create(name, el.GetInt32()));
            Assert.HasCount(2, result);
            Assert.AreEqual(1, result["x"]);
            Assert.AreEqual(2, result["y"]);
            Assert.IsTrue(json.TryReadObjectAsMap("values", (name, el) => Tuple.Create(name, el.GetInt32()), out Dictionary<string, int>? present));
            Assert.IsNotNull(present);
            Assert.AreEqual(3, present["skip"]);
            Assert.IsFalse(json.TryReadObjectAsMap("missing", (name, el) => Tuple.Create(name, el.GetInt32()), out Dictionary<string, int>? missing));
            Assert.IsNull(missing);
        }

        [TestMethod]
        public void PropertyReadersReturnValuesAndDefaults()
        {
            JsonElement json = Parse("""{"name":"test","flag":true,"number":42,"unsigned":4294967295,"long":9223372036854775807,"mode":"friday","parsed":"17"}""");
            Assert.AreEqual("test", json.GetPropertyValue("name", "default"));
            Assert.AreEqual("default", json.GetPropertyValue("missing", "default"));
            Assert.IsTrue(json.GetPropertyValue("flag", false));
            Assert.IsFalse(json.GetPropertyValue("missing", false));
            Assert.AreEqual(42, json.GetPropertyValue("number", -1));
            Assert.AreEqual(-1, json.GetPropertyValue("missing", -1));
            Assert.AreEqual(uint.MaxValue, json.GetPropertyValue("unsigned", 0u));
            Assert.AreEqual(long.MaxValue, json.GetPropertyValue("long", 0L));
            Assert.AreEqual(DayOfWeek.Friday, json.GetPropertyEnumValue("mode", DayOfWeek.Monday));
            Assert.AreEqual(DayOfWeek.Sunday, json.GetPropertyEnumValue("missing", DayOfWeek.Sunday));
            Assert.AreEqual(17, json.GetPropertyValue("parsed", s => int.Parse(s, CultureInfo.InvariantCulture), -1));
        }

        [TestMethod]
        public void WriteStringArraySerialisesValuesAndEmptyCollections()
        {
            using MemoryStream buffer = new MemoryStream();
            using (Utf8JsonWriter writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                writer.WriteStringArray("values", new string?[] { "x", null, "z" });
                writer.WriteStringArray("empty", Array.Empty<string>());
                writer.WriteStringArray<string>("nothing", null);
                writer.WriteEndObject();
            }
            using JsonDocument document = JsonDocument.Parse(buffer.ToArray());
            JsonElement root = document.RootElement;
            JsonElement values = root.GetProperty("values");
            Assert.AreEqual(3, values.GetArrayLength());
            Assert.AreEqual("x", values[0].GetString());
            Assert.AreEqual(JsonValueKind.Null, values[1].ValueKind);
            Assert.AreEqual("z", values[2].GetString());
            Assert.AreEqual(0, root.GetProperty("empty").GetArrayLength());
            Assert.AreEqual(0, root.GetProperty("nothing").GetArrayLength());
        }
    }
}
