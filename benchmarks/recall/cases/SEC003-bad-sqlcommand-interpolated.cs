// rule: SEC003
// kind: vulnerable
// note: request parameter interpolated into a SqlCommand
using System.Data.SqlClient;
public class Users
{
    public SqlCommand Find(string name) => new SqlCommand(/*expect:SEC003*/ $"SELECT * FROM Users WHERE Name = '{name}'");
}
