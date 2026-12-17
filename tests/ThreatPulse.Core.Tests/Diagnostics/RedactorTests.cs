using ThreatPulse.Core.Diagnostics;
using Xunit;

namespace ThreatPulse.Core.Tests;

public class RedactorTests
{
    private static string R(string s, params string[] secrets) => new Redactor(secrets).Redact(s);

    [Theory]
    [InlineData("key sk-ant-api03-FAKEFAKEFAKEFAKE1234 end")]
    [InlineData("key sk-FAKEFAKEFAKEFAKEFAKE1234 end")]
    [InlineData("key sk-or-v1-FAKEFAKEFAKEFAKEFAKE1234 end")]
    [InlineData("key AIzaSyFAKEFAKEFAKEFAKEFAKE12345678 end")]
    [InlineData("key ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234 end")]
    [InlineData("key github_pat_FAKEFAKEFAKEFAKEFAKE1234 end")]
    public void Known_key_shapes_are_masked(string input)
    {
        var o = R(input);
        Assert.Equal("key [redacted] end", o);
    }

    [Fact]
    public void Registered_secret_values_are_masked_anywhere()
    {
        var o = R("smtp login with hunter2-secret failed; engine key abc123XYZ789 used", "hunter2-secret", "abc123XYZ789");
        Assert.DoesNotContain("hunter2-secret", o);
        Assert.DoesNotContain("abc123XYZ789", o);
        Assert.Contains("[redacted]", o);
    }

    [Fact]
    public void Very_short_secrets_are_ignored_so_normal_text_survives()
    {
        Assert.Equal("the cat sat", R("the cat sat", "cat"));
    }

    [Fact]
    public void Bearer_header_and_llama_api_key_argument_are_masked()
    {
        var o = R("Authorization: Bearer FAKEtokenFAKEtoken1234 and llama-server.exe --port 8080 --api-key FAKEengineKEY99 --model x.gguf");
        Assert.DoesNotContain("FAKEtoken", o);
        Assert.DoesNotContain("FAKEengineKEY99", o);
        Assert.Contains("--model x.gguf", o);
    }

    [Fact]
    public void Key_value_pairs_keep_the_name_and_mask_the_value()
    {
        var o = R("password=SuperSecret99 and \"apiKey\": \"abcd1234efgh\"");
        Assert.Equal("password=[redacted] and \"apiKey\": \"[redacted]\"", o);
    }

    [Fact]
    public void Email_addresses_are_masked()
    {
        Assert.Equal("from [email] to [email].", R("from jane.doe+tp@example.co.uk to bob@mail.example.com."));
    }

    [Theory]
    [InlineData(@"C:\Users\jsmith\AppData\Local\ThreatPulse\logs", @"C:\Users\<user>\AppData\Local\ThreatPulse\logs")]
    [InlineData(@"c:\users\JSmith\Documents", @"c:\users\<user>\Documents")]
    [InlineData(@"D:\Users\jsmith\x.gguf", @"D:\Users\<user>\x.gguf")]
    [InlineData("C:/Users/jsmith/models", "C:/Users/<user>/models")]
    [InlineData(@"C:\Users\John Smith\Desktop\a.txt", @"C:\Users\<user>\Desktop\a.txt")]
    [InlineData(@"opened C:\Users\jsmith", @"opened C:\Users\<user>")]
    public void User_name_in_profile_paths_is_replaced(string input, string expected) => Assert.Equal(expected, R(input));

    [Fact]
    public void Already_redacted_paths_and_other_paths_are_left_alone()
    {
        Assert.Equal(@"C:\Users\<user>\x", R(@"C:\Users\<user>\x"));
        Assert.Equal(@"D:\models\qwen.gguf", R(@"D:\models\qwen.gguf"));
    }

    [Fact]
    public void Redact_is_null_safe_and_idempotent()
    {
        Assert.Equal("", new Redactor().Redact(null));
        var once = R("sk-ant-api03-FAKEFAKEFAKEFAKE1234 jane@example.com C:\\Users\\jane\\x");
        Assert.Equal(once, R(once));
    }
}
