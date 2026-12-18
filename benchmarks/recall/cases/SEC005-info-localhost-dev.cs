// rule: SEC005
// kind: info
// note: localhost development database credentials are reported as Info, not Warning (PR #7 change)
public class DesignTime
{
    public string Connection = /*expect-info:SEC005*/ "Server=localhost;Database=dev;User Id=sa;Password=Dev#12345;";
}
