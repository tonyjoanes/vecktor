// rule: SEC003
// kind: safe
// note: parameterized SQL, constant text
using System.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
public class Users
{
    public SqlCommand Find(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name");
        return cmd;
    }
    public void Delete(object db, int id) => db.ExecuteSqlRaw("DELETE FROM Users WHERE Id = {0}", id);
}
