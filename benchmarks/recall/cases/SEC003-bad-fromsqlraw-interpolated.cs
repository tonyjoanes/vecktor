// rule: SEC003
// kind: vulnerable
// note: FromSqlRaw with interpolation (the safe alternative is FromSqlInterpolated)
using System.Linq;
using Microsoft.EntityFrameworkCore;
public class Users
{
    public IQueryable<string> ByRole(IQueryable<string> users, string role) => users.FromSqlRaw(/*expect:SEC003*/ $"SELECT * FROM Users WHERE Role = '{role}'");
}
