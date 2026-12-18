namespace System.Data.SqlClient
{
    public class SqlCommand
    {
        public SqlCommand() { }
        public SqlCommand(string cmdText) { }
        public string CommandText { get; set; } = "";
    }

    public class SqlCommandBuilder
    {
        public string QuoteIdentifier(string unquotedIdentifier) => "[" + unquotedIdentifier + "]";
    }
}

namespace Microsoft.EntityFrameworkCore
{
    public static class RelationalDatabaseFacadeExtensions
    {
        public static int ExecuteSqlRaw(this object db, string sql, params object[] parameters) => 0;
        public static System.Linq.IQueryable<T> FromSqlRaw<T>(this System.Linq.IQueryable<T> set, string sql, params object[] parameters) => set;
        public static System.Linq.IQueryable<T> FromSqlInterpolated<T>(this System.Linq.IQueryable<T> set, System.FormattableString sql) => set;
    }
}
