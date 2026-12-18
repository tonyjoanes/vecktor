// rule: SEC003
// kind: vulnerable
// note: CommandText assigned from a local built by concatenation
// known-gap: yes
using System.Data.SqlClient;
public class Users
{
    public void Search(SqlCommand cmd, string term)
    {
        var sql = "SELECT * FROM Users WHERE Name LIKE '%" + term + "%'";
        cmd.CommandText = /*expect:SEC003*/ sql;
    }
}
