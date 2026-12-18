// rule: SEC005
// kind: safe
// note: placeholder and redacted passwords (PR #7 fix)
public class Hints
{
    public string Setup = "Server=db;User Id=app;Password=pass;";
    public string Logged = "Password = [redacted]";
    public string Masked = "Password=********;";
    public string Change = "Password=changeme;";
}
