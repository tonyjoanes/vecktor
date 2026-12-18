// rule: SEC001
// kind: vulnerable
// note: CleanArchitecture-style wrapper MapGet(group, handler) in the app namespace; the inner framework call is hidden because the wrapper returns an endpoint builder
// known-gap: yes
using Microsoft.AspNetCore.Builder;
namespace MyApp.Infrastructure
{
    public static class EndpointRouteBuilderExtensions
    {
        public static RouteHandlerBuilder MapGet(this IEndpointRouteBuilder b, System.Delegate handler, string pattern = "") => b.MapGet(pattern, handler);
    }
}
namespace MyApp.Endpoints
{
    using MyApp.Infrastructure;
    public static class AdminEndpoints
    {
        public static void Map(RouteGroupBuilder group) {
            /*expect:SEC001*/ group.MapGet(() => "secrets", "/admin/secrets");
        }
    }
}
