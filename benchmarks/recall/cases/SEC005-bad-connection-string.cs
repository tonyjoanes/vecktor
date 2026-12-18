// rule: SEC005
// kind: vulnerable
// note: connection string with a remote server password
public class Db
{
    public string Connection = /*expect:SEC005*/ "Server=db.prod.example.net;Database=app;User Id=app;Password=Xk29#pQz;";
}
