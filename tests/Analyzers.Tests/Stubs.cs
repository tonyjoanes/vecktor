namespace Vektor.Analyzers.Tests
{
    internal static class Stubs
    {
        public const string AspNet = @"
namespace Microsoft.AspNetCore.Mvc {
  public class ControllerBase {}
  public abstract class HttpMethodAttribute : System.Attribute {}
  public class HttpGetAttribute : HttpMethodAttribute {}
}
namespace Microsoft.AspNetCore.Authorization {
  public class AuthorizeAttribute : System.Attribute {}
  public class AllowAnonymousAttribute : System.Attribute {}
}";
        public const string Newtonsoft = @"
namespace Newtonsoft.Json {
  public enum TypeNameHandling { None = 0, Objects = 1, All = 3 }
  public class JsonSerializerSettings { public TypeNameHandling TypeNameHandling { get; set; } }
}";
        public const string Sql = @"
namespace System.Data.SqlClient {
  public class SqlCommand { public SqlCommand(string text) {} public string CommandText { get; set; } = """"; }
}
namespace Microsoft.EntityFrameworkCore {
  public static class RelationalExt { public static int ExecuteSqlRaw(this object db, string sql, params object[] p) => 0; }
}";
    }
}
