// rule: SEC003
// kind: safe
// note: SEC003 is skipped in test assemblies (PR #7 change)
// test-assembly: true
using System.Data.SqlClient;
public class UsersTests
{
    public SqlCommand Find(string name) => new SqlCommand($"SELECT * FROM Users WHERE Name = '{name}'");
}
