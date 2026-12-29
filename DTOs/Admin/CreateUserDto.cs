using System.ComponentModel.DataAnnotations;

namespace ClinicoreApi.DTOs.Admin;

public class CreateUserDto
{
    [Required]
    [StringLength(100)]
    public string FirstName { get; set; } = string.Empty;

    [Required]
    [StringLength(100)]
    public string LastName { get; set; } = string.Empty;

    [Required]
    [StringLength(50)]
    public string UserName { get; set; } = string.Empty;

    [Required]
    [StringLength(20)]
    public string Role { get; set; } = string.Empty;

    [Required]
    [MinLength(8)]
    public string TemporaryPassword { get; set; } = string.Empty;
}