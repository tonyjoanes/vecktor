// rule: SEC003
// kind: safe
// note: identifier passed through QuoteIdentifier, directly and via a local (PR #7 fix)
using System.Data.SqlClient;
public class Schema
{
    public SqlCommand Count(string table) => new SqlCommand("SELECT COUNT(*) FROM " + new SqlCommandBuilder().QuoteIdentifier(table));
    public SqlCommand CountLocal(string table)
    {
        var quoted = new SqlCommandBuilder().QuoteIdentifier(table);
        return new SqlCommand($"SELECT COUNT(*) FROM {quoted}");
    }
}
