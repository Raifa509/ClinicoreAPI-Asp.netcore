using Microsoft.AspNetCore.Identity;

namespace ClinicoreApi.Models;

public class AppUser : IdentityUser
{
    public string FirstName { get; set; } = string.Empty;
     public string LastName { get; set; } = string.Empty;

    public bool IsActive { get; set; } = true;
    public bool MustChangePassword{get;set;}=true;
    public DateTime CreatedAt{get;set;}=DateTime.UtcNow;

    public DateTime? LastLoginAt{get;set;}

}