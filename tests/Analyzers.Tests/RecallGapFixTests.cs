using System.Threading.Tasks;
using Microsoft.CodeAnalysis.Testing;
using Xunit;

namespace Vektor.Analyzers.Tests
{
    /// <summary>Unit tests for the six analyzer gaps recorded as known-gap cases by the recall suite in PR #8.</summary>
    public class RecallGapFixTests : RuleTests
    {
        private static DiagnosticResult D(string id) => new DiagnosticResult(id,
            id == "SEC001" ? Microsoft.CodeAnalysis.DiagnosticSeverity.Info : Microsoft.CodeAnalysis.DiagnosticSeverity.Warning);

        private const string Minimal = @"
namespace Microsoft.AspNetCore.Builder {
  public interface IEndpointRouteBuilder {}
  public interface IEndpointConventionBuilder {}
  public class RouteHandlerBuilder : IEndpointConventionBuilder {}
  public class RouteGroupBuilder : IEndpointRouteBuilder, IEndpointConventionBuilder {}
  public static class EndpointRouteBuilderExtensions {
    public static RouteHandlerBuilder MapGet(this IEndpointRouteBuilder b, string p, System.Delegate h) => new RouteHandlerBuilder();
    public static RouteHandlerBuilder MapPost(this IEndpointRouteBuilder b, string p, System.Delegate h) => new RouteHandlerBuilder();
    public static RouteGroupBuilder MapGroup(this IEndpointRouteBuilder b, string p) => new RouteGroupBuilder();
  }
  public static class AuthExt {
    public static T RequireAuthorization<T>(this T b) where T : IEndpointConventionBuilder => b;
    public static T AllowAnonymous<T>(this T b) where T : IEndpointConventionBuilder => b;
  }
}
namespace Microsoft.AspNetCore.Authorization { public class AuthorizeAttribute : System.Attribute {} }
";

        // SEC002: test assemblies
        [Fact]
        public Task Sec002_is_skipped_in_test_assemblies() => RunAsTestAssembly<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
class C { object M() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }; }");

        [Fact]
        public Task Sec002_flags_same_code_outside_test_assemblies() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
class C { object M() => new JsonSerializerSettings { {|#0:TypeNameHandling = TypeNameHandling.All|} }; }",
            D("SEC002").WithLocation(0));

        // SEC002: copies from settings that are None
        [Fact]
        public Task Sec002_allows_copy_from_settings_that_default_to_none() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
static class X {
  static readonly JsonSerializerSettings Source = new JsonSerializerSettings();
  static readonly JsonSerializerSettings Explicit = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
  public static JsonSerializerSettings Copy() => new JsonSerializerSettings { TypeNameHandling = Source.TypeNameHandling };
  public static JsonSerializerSettings CopyExplicit() => new JsonSerializerSettings { TypeNameHandling = Explicit.TypeNameHandling };
}");

        [Fact]
        public Task Sec002_flags_copy_from_settings_that_enable_type_names_change_later_or_are_unknown() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
static class X {
  static readonly JsonSerializerSettings Typed = new JsonSerializerSettings { {|#3:TypeNameHandling = TypeNameHandling.All|} };
  static readonly JsonSerializerSettings Mutable = new JsonSerializerSettings();
  static X() { {|#4:Mutable.TypeNameHandling = TypeNameHandling.All|}; }
  public static JsonSerializerSettings A() => new JsonSerializerSettings { {|#0:TypeNameHandling = Typed.TypeNameHandling|} };
  public static JsonSerializerSettings B() => new JsonSerializerSettings { {|#1:TypeNameHandling = Mutable.TypeNameHandling|} };
  public static JsonSerializerSettings C(JsonSerializerSettings unknown) => new JsonSerializerSettings { {|#2:TypeNameHandling = unknown.TypeNameHandling|} };
}",
            D("SEC002").WithLocation(0), D("SEC002").WithLocation(1), D("SEC002").WithLocation(2), D("SEC002").WithLocation(3), D("SEC002").WithLocation(4));

        // SEC001: app-defined Map* wrappers
        [Fact]
        public Task Sec001_flags_app_defined_map_wrappers() => Run<MinimalApiAuthorizationAnalyzer>(Minimal + @"
using Microsoft.AspNetCore.Builder;
namespace MyApp {
  static class EndpointRouteBuilderExtensions {
    public static RouteHandlerBuilder MapGet(this IEndpointRouteBuilder b, System.Delegate handler, string pattern = ""x"") => b.MapGet(pattern, handler);
    public static RouteHandlerBuilder MapPost(this IEndpointRouteBuilder b, System.Delegate handler, string pattern = ""x"") => b.MapPost(pattern, handler);
  }
  static class Endpoints {
    public static void Map(RouteGroupBuilder g) {
      g.{|#0:MapGet|}(() => ""a"", ""/admin"");
      g.MapPost(() => ""b"", ""/admin"").RequireAuthorization();
      g.MapGet(() => ""c"", ""/open"").AllowAnonymous();
    }
  }
}",
            D("SEC001").WithLocation(0).WithArguments("MapGet"));

        [Fact]
        public Task Sec001_ignores_unrelated_map_methods() => Run<MinimalApiAuthorizationAnalyzer>(Minimal + @"
using Microsoft.AspNetCore.Builder;
static class Other {
  public static RouteHandlerBuilder MapGet(this string s, System.Delegate handler) => new RouteHandlerBuilder();
  public static RouteHandlerBuilder MapDelete(IEndpointRouteBuilder b, System.Delegate handler) => new RouteHandlerBuilder();
}
static class Use {
  static void M(IEndpointRouteBuilder app) { ""x"".MapGet(() => 1); Other.MapDelete(app, () => 1); }
}");

        // SEC001: RequireAuthorization earlier on a group parameter
        [Fact]
        public Task Sec001_respects_authorization_called_earlier_on_group_parameter() => Run<MinimalApiAuthorizationAnalyzer>(Minimal + @"
using Microsoft.AspNetCore.Builder;
static class Lists {
  public static void Map(RouteGroupBuilder group) {
    group.RequireAuthorization();
    group.MapGet(""/a"", () => 1);
    group.MapPost(""/a"", () => 1);
  }
  public static void Anon(RouteGroupBuilder group) {
    group.AllowAnonymous();
    group.MapGet(""/b"", () => 1);
  }
  public static void Conditional(RouteGroupBuilder group, bool secure) {
    if (secure) group.RequireAuthorization();
    group.{|#0:MapGet|}(""/c"", () => 1);
  }
  public static void Other(RouteGroupBuilder group, RouteGroupBuilder other) {
    other.RequireAuthorization();
    group.{|#1:MapGet|}(""/e"", () => 1);
  }
}",
            D("SEC001").WithLocation(0).WithArguments("MapGet"), D("SEC001").WithLocation(1).WithArguments("MapGet"));

        // SEC003: SQL built into a local
        [Fact]
        public Task Sec003_follows_locals_built_earlier_in_the_method() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using System.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
class T {
  void M(SqlCommand c, string term, object db) {
    var sql = ""SELECT * FROM Users WHERE Name = '"" + term;
    c.CommandText = {|#0:sql|};
    string q = $""DELETE FROM Users WHERE Id = {term}"";
    var cmd = new SqlCommand({|#1:q|});
    string later;
    later = ""SELECT "" + term;
    db.ExecuteSqlRaw({|#2:later|});
  }
}",
            D("SEC003").WithLocation(0).WithArguments("CommandText"),
            D("SEC003").WithLocation(1).WithArguments("SqlCommand"),
            D("SEC003").WithLocation(2).WithArguments("ExecuteSqlRaw"));

        [Fact]
        public Task Sec003_locals_with_safe_sql_stay_clean() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using System.Data.SqlClient;
class Builder { public string QuoteIdentifier(string s) => s; }
class T {
  const string Table = ""Users"";
  void M(SqlCommand c, string name) {
    var constant = ""SELECT * FROM Users WHERE Id = @id"";
    c.CommandText = constant;
    var joined = ""SELECT "" + ""* FROM "" + Table;
    c.CommandText = joined;
    var quoted = new Builder().QuoteIdentifier(name);
    var ddl = ""DROP TABLE "" + quoted;
    c.CommandText = ddl;
  }
  void FromParameter(SqlCommand c, string sql) { c.CommandText = sql; }
}");

        // SEC005: letters-only secrets
        [Fact]
        public Task Sec005_flags_letters_only_secrets_with_secret_names() => Run<HardcodedSecretAnalyzer>(@"
static class AuthorizationConstants {
  public const string JWT_SECRET_KEY = {|#0:""SecretKeyOfDoomThatMustBeAMinimumNumberOfBytes""|};
  private const string ClientSecret = {|#1:""abcdefghijklmnopqrstuvwxyZABCDEFG""|};
}",
            D("SEC005").WithLocation(0).WithArguments("JWT_SECRET_KEY"),
            D("SEC005").WithLocation(1).WithArguments("ClientSecret"));

        [Fact]
        public Task Sec005_ignores_letters_only_names_placeholders_and_weak_names() => Run<HardcodedSecretAnalyzer>(@"
static class C {
  public const string PASSWORD_RECOVERY = ""PasswordRecovery"";
  public const string JwtSecretKeyName = ""JsonWebTokenSigningSecretKeyIdentifier"";
  public const string PasswordPolicy = ""RequireUppercaseLowercaseAndSpecialCharacters"";
  public const string DefaultSecret = ""ChangeMeBeforeDeployingToProduction"";
  public const string ApiToken = ""LettersOnlyButTokenIsNotAStrongSecretName"";
  public const string ClientSecretShort = ""ShortLettersOnlyValue"";
  public const string SigningSecret = ""ALLUPPERCASELETTERSVALUEONLYHERE"";
  public const string DisplayName = ""SecretKeyOfDoomThatMustBeAMinimumNumberOfBytes"";
}");

        [Fact]
        public Task Sec002_allows_copy_through_local_from_static_constructor_settings() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
static class NewtonsoftJsonMessageSerializer {
  internal static JsonSerializerSettings SerializerSettings;
  static NewtonsoftJsonMessageSerializer() {
    SerializerSettings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
  }
}
static class Xml {
  static JsonSerializerSettings CreateSerializer() {
    var serializerSettings = new JsonSerializerSettings { TypeNameHandling = NewtonsoftJsonMessageSerializer.SerializerSettings.TypeNameHandling };
    return serializerSettings;
  }
  static JsonSerializerSettings CreateViaLocal() {
    var source = NewtonsoftJsonMessageSerializer.SerializerSettings;
    return new JsonSerializerSettings { TypeNameHandling = source.TypeNameHandling };
  }
}");

        // Review follow-ups
        [Fact]
        public Task Sec002_still_flags_copy_from_visible_settings_that_other_assemblies_could_change() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
public static class Shared { public static readonly JsonSerializerSettings Source = new JsonSerializerSettings(); }
class C { object M() => new JsonSerializerSettings { {|#0:TypeNameHandling = Shared.Source.TypeNameHandling|} }; }",
            D("SEC002").WithLocation(0));

        [Fact]
        public Task Sec005_flags_letters_only_private_key_values() => Run<HardcodedSecretAnalyzer>(@"
class C
{
    const string PrivateKey = {|#0:""AbCdEfGhIjKlMnOpQrStUvWxYzAbCd""|};
    const string ClientSecret = {|#1:""AbCdEfGhIjKlMnOpQrStUvWxYzAbCd""|};
    const string SecretKeyName = ""AbCdEfGhIjKlMnOpQrStUvWxYzAbCd"";
}",
            D("SEC005").WithLocation(0).WithArguments("PrivateKey"),
            D("SEC005").WithLocation(1).WithArguments("ClientSecret"));

        // SEC003: quoting helpers with other names
        [Fact]
        public Task Sec003_trusts_literal_and_identifier_helpers_inline_and_through_locals() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using Microsoft.EntityFrameworkCore;
using System.Threading.Tasks;
class Dialect
{
  protected static string FormatLiteral(string v) => ""'"" + v.Replace(""'"", ""''"") + ""'"";
  string DelimitIdentifier(string v) => ""\"""" + v + ""\"""";
  System.Threading.Tasks.Task M(object db, string table)
  {
    var sql = $""SELECT 1 WHERE t = {FormatLiteral(table)}"";
    var column = DelimitIdentifier(table);
    var sql2 = ""SELECT "" + column + "" FROM x"";
    db.ExecuteSqlRaw(sql);
    db.ExecuteSqlRaw(sql2);
    return Task.CompletedTask;
  }
}");

        [Fact]
        public Task Sec003_does_not_trust_bare_escape_or_format() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using Microsoft.EntityFrameworkCore;
class Dialect
{
  static string Escape(string v) => v;
  static string Format(string v) => v;
  void M(object db, string table)
  {
    db.ExecuteSqlRaw({|#0:""SELECT "" + Escape(table)|});
    db.ExecuteSqlRaw({|#1:$""SELECT {Format(table)}""|});
  }
}",
            D("SEC003").WithLocation(0).WithArguments("ExecuteSqlRaw"),
            D("SEC003").WithLocation(1).WithArguments("ExecuteSqlRaw"));

        [Fact]
        public Task Sec003_still_flags_an_unquoted_parameter_next_to_a_quoted_one() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using Microsoft.EntityFrameworkCore;
class Dialect
{
  static string FormatLiteral(string v) => v;
  void M(object db, string table, string other)
  {
    var sql = $""SELECT {FormatLiteral(table)} FROM {other}"";
    db.ExecuteSqlRaw({|#0:sql|});
  }
}",
            D("SEC003").WithLocation(0).WithArguments("ExecuteSqlRaw"));

        // SEC003: string.Join over quoting calls
        [Fact]
        public Task Sec003_trusts_a_join_of_quoted_items() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using Microsoft.EntityFrameworkCore;
using System.Linq;
class Dialect
{
  string DelimitIdentifier(string v) => v;
  void M(object db, string[] names, string a, string b)
  {
    var cols = string.Join("", "", names.Select(x => DelimitIdentifier(x)));
    var arr = string.Join("", "", names.Select(x => DelimitIdentifier(x)!).ToArray());
    var two = string.Join("", "", DelimitIdentifier(a), DelimitIdentifier(b));
    db.ExecuteSqlRaw(""SELECT "" + cols + "" FROM t"");
    db.ExecuteSqlRaw(""SELECT "" + arr + "" FROM t"");
    db.ExecuteSqlRaw(""SELECT "" + two + "" FROM t"");
  }
}");

        [Fact]
        public Task Sec003_does_not_trust_a_join_of_unquoted_or_mixed_items() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using Microsoft.EntityFrameworkCore;
using System.Linq;
class Dialect
{
  string DelimitIdentifier(string v) => v;
  void M(object db, string[] names, string a, string b)
  {
    var raw = string.Join("", "", names);
    var selectedRaw = string.Join("", "", names.Select(x => x + ""!""));
    var mixed = string.Join("", "", DelimitIdentifier(a), b);
    var notAJoin = names.Select(x => DelimitIdentifier(x)).First();
    db.ExecuteSqlRaw({|#0:""SELECT "" + raw + "" FROM t""|});
    db.ExecuteSqlRaw({|#1:""SELECT "" + selectedRaw + "" FROM t""|});
    db.ExecuteSqlRaw({|#2:""SELECT "" + mixed + "" FROM t""|});
  }
}",
            D("SEC003").WithLocation(0).WithArguments("ExecuteSqlRaw"),
            D("SEC003").WithLocation(1).WithArguments("ExecuteSqlRaw"),
            D("SEC003").WithLocation(2).WithArguments("ExecuteSqlRaw"));
    }
}
