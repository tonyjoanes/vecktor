// rule: SEC003
// kind: safe
// note: FromSqlInterpolated parameterizes interpolated values
using System.Linq;
using Microsoft.EntityFrameworkCore;
public class Users
{
    public IQueryable<string> ByRole(IQueryable<string> users, string role) => users.FromSqlInterpolated($"SELECT * FROM Users WHERE Role = {role}");
}
