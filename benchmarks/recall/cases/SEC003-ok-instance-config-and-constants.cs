// rule: SEC003
// kind: safe
// note: table name from an injected instance member, and nested constant concatenation
using System.Data.SqlClient;
public class Repo
{
    private readonly string _table = "Users";
    private const string Prefix = "SELECT ";
    public SqlCommand All() => new SqlCommand($"SELECT * FROM {_table}");
    public SqlCommand Cols(SqlCommand cmd) { cmd.CommandText = Prefix + "Id" + ", Name FROM Users"; return cmd; }
}
