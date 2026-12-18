// rule: SEC001
// kind: vulnerable
// note: endpoint on a local group variable that was never secured
using Microsoft.AspNetCore.Builder;
public static class Routes
{
    public static void Map(IEndpointRouteBuilder app)
    {
        var admin = app.MapGroup("/admin");
        admin./*expect:SEC001*/MapDelete("/users/{id}", () => "deleted");
    }
}
