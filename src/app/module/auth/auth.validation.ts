import z from "zod";

const PatientRegistrationZodSchema = z.object({
  name: z
    .string("Invalid Name format")
    .min(3, "Name must be at least 3 characters long")
    .max(15, "Name must be no more than 15 characters long"),
  email: z.email("Enter a valid email address"),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must be 128 characters or fewer")
    .regex(/[a-z]/, "Include at least one lowercase letter")
    .regex(/[A-Z]/, "Include at least one uppercase letter")
    .regex(/[0-9]/, "Include at least one number")
    .regex(/[^A-Za-z0-9]/, "Include at least one special character"),
  patient: z
    .object({
      contactNumber: z.string().optional(),
    })
    .optional(),
});

const PatientVerifyZodSchema = z.object({
  email: z.email("Enter a valid email address"),
  otp: z.string().length(6, "OTP must be 6 digits").regex(/^\d+$/, "OTP must be a number"),

});
// .refine((data) => data.password === data.confirmPassword, {
//     message: "Passwords do not match",
//     path: ["confirmPassword"],
//   });

const loginZodSchema = z.object({
  email: z.email("Enter a valid email address"),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must be 128 characters or fewer")
    .regex(/[a-z]/, "Include at least one lowercase letter")
    .regex(/[A-Z]/, "Include at least one uppercase letter")
    .regex(/[0-9]/, "Include at least one number")
    .regex(/[^A-Za-z0-9]/, "Include at least one special character"),
  
})

const forgotPasswordZodSchema = z.object({
  email: z.email("Enter a valid email address"),
})

const resetPasswordZodSchema = z.object({
  email: z.email("Enter a valid email address"),
  newPassword: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must be 128 characters or fewer")
    .regex(/[a-z]/, "Include at least one lowercase letter")
    .regex(/[A-Z]/, "Include at least one uppercase letter")
    .regex(/[0-9]/, "Include at least one number")
    .regex(/[^A-Za-z0-9]/, "Include at least one special character"),
  otp: z.string().length(6, "OTP must be 6 digits").regex(/^\d+$/, "OTP must be a number"),
})

export const UserValidation = {
  PatientRegistrationZodSchema,
  PatientVerifyZodSchema,
  loginZodSchema,
  forgotPasswordZodSchema,
  resetPasswordZodSchema,
}