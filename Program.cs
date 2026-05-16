using System;
using System.Threading.Tasks;

namespace UKMODSIntegration
{
    public class Program
    {
        public static async Task Main(string[] args)
        {
            MODSTokenService service = new MODSTokenService();
            string tokenResponseJson = await service.GetTokenAsync();
            Console.WriteLine("Token Response:");
            Console.WriteLine(tokenResponseJson);
        }
    }
}
