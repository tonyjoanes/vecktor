// rule: SEC003
// kind: vulnerable
// note: EF ExecuteSqlRaw with concatenated input
using Microsoft.EntityFrameworkCore;
public class Users
{
    public void Delete(object db, string id) => db.ExecuteSqlRaw(/*expect:SEC003*/ "DELETE FROM Users WHERE Id = " + id);
}
