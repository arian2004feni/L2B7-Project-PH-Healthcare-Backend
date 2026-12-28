import bcrypt from "bcryptjs";
import type { JwtPayload, SignOptions } from "jsonwebtoken";
import {
	AuthProvider,
	Role,
	UserStatus,
} from "../../../generated/prisma/enums";
import config from "../../config";
import { prisma } from "../../lib/prisma";
import { jwtUtils } from "../../utils/jwt";
import type {
	IForgotPasswordPayload,
	IGoogleLoginPayload,
	ILoginUserPayload,
	IRegisterPatientPayload,
	IRequestUser,
	IResetPasswordPayload,
} from "./auth.interface";
import { googleClient } from "../../lib/googleAuth";
import type { TokenPayload } from "google-auth-library";
import crypto from 'crypto';
import { redisClient } from "../../lib/redis";
import { transporter } from "../../lib/nodemailer";
import ejs from 'ejs';
import path from "path";

const registerPatient = async (payload: IRegisterPatientPayload) => {
	const { name, password } = payload;
	const email = payload.email.trim().toLowerCase();

	const isUserExists = await prisma.user.findUnique({
		where: { email },
	});

	if (isUserExists) {
		throw new Error("User with this email already exists");
	}

	const hashedPassword = await bcrypt.hash(password, 8);

	const createdUser = await prisma.user.create({
		data: {
			name,
			email,
			password: hashedPassword,
			role: Role.PATIENT,
			status: UserStatus.ACTIVE,
			emailVerified: false,
			patient: {
				create: { name, email },
			},
		},
		omit: { password: true },
		include: { patient: true },
	});

	const { patient, ...user } = createdUser;
	const jwtPayload = {
		userId: user.id,
		name: user.name,
		email: user.email,
		role: user.role,
	};

	const accessToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_access_secret,
		config.jwt_access_expires_in as SignOptions,
	);

	const refreshToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_refresh_secret,
		config.jwt_refresh_expires_in as SignOptions,
	);

	return {
		user,
		patient,
		accessToken,
		refreshToken,
	};
};

const loginUser = async (payload: ILoginUserPayload) => {
	const { password } = payload;
	const email = payload.email.trim().toLowerCase();

	const user = await prisma.user.findUnique({
		where: { email },
	});

	if (!user) {
		throw new Error("User not found");
	}

	if (user.status === UserStatus.BLOCKED) {
		throw new Error("User is blocked");
	}

	if (user.isDeleted || user.status === UserStatus.DELETED) {
		throw new Error("User is deleted");
	}

	if (user.password === null && user.googleId !== null) {
		throw new Error(
			"User Already Has google Regsitered Account. Try Login with google.",
		);
	}

	const isPasswordMatched =
		user.password && (await bcrypt.compare(password, user.password));

	if (!isPasswordMatched) {
		throw new Error("Invalid credentials");
	}

	const jwtPayload = {
		userId: user.id,
		name: user.name,
		email: user.email,
		role: user.role,
	};

	const accessToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_access_secret,
		config.jwt_access_expires_in as SignOptions,
	);

	const refreshToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_refresh_secret,
		config.jwt_refresh_expires_in as SignOptions,
	);

	return {
		accessToken,
		refreshToken,
	};
};

const getMe = async (user: IRequestUser) => {
	const isUserExists = await prisma.user.findUnique({
		where: {
			id: user.userId,
		},
		include: {
			patient: true,
		},
		omit: {
			password: true,
		},
	});

	if (!isUserExists) {
		throw new Error("User not found");
	}

	return isUserExists;
};

const refreshToken = async (token: string) => {
	const verifiedRefreshToken = jwtUtils.verifyToken(
		token,
		config.jwt_refresh_secret,
	);

	if (!verifiedRefreshToken.success || !verifiedRefreshToken.data) {
		throw new Error(
			config.node_env === "development"
				? verifiedRefreshToken.error
				: "Invalid refresh token",
		);
	}

	const data = verifiedRefreshToken.data as JwtPayload;

	const user = await prisma.user.findUnique({
		where: { id: data.userId },
	});

	if (!user || user.isDeleted || user.status !== UserStatus.ACTIVE) {
		throw new Error("User is inactive or not found");
	}

	const jwtPayload = {
		userId: user.id,
		name: user.name,
		email: user.email,
		role: user.role,
	};

	const accessToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_access_secret,
		config.jwt_access_expires_in as SignOptions,
	);

	const refreshToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_refresh_secret,
		config.jwt_refresh_expires_in as SignOptions,
	);

	return {
		accessToken,
		refreshToken,
	};
};

const googleLogin = async (payload: IGoogleLoginPayload) => {
	let googleIdTokenPayload: TokenPayload | null | undefined = null;
	try {
		const ticket = await googleClient.verifyIdToken({
			idToken: payload.idToken,
			audience: config.google_client_id,
		});

		googleIdTokenPayload = ticket.getPayload();
	} catch (error) {
		console.log("google id token verification failed", error);
		throw new Error("Problem with Google ID token verification");
	}

	if (!googleIdTokenPayload) {
		throw new Error("Invalid Google ID token");
	}
	if (!googleIdTokenPayload.email) {
		throw new Error("Email not found in Google ID token");
	}
	if (!googleIdTokenPayload.name) {
		throw new Error("Name not found in Google ID token");
	}

	const ifPatientExistsWithGoogleAuth = await prisma.user.findUnique({
		where: {
			email: googleIdTokenPayload.email,
			role: Role.PATIENT,
			googleId: googleIdTokenPayload.sub,
		},
	});

	let user = ifPatientExistsWithGoogleAuth;

	// if (!user || user.isDeleted || user.status !== UserStatus.ACTIVE) {
	// 	throw new Error("User is inactive or not found");
	// }

	if (!ifPatientExistsWithGoogleAuth) {
		const ifPatientExistsWithCredentials = await prisma.user.findUnique({
			where: {
				email: googleIdTokenPayload.email,
				role: Role.PATIENT,
				authProvider: AuthProvider.CREDENTIAL,
			},
		});

		if (ifPatientExistsWithCredentials) {
			if (ifPatientExistsWithCredentials.status === UserStatus.BLOCKED) {
				throw new Error("User is Blocked");
			}
			if (!ifPatientExistsWithCredentials.emailVerified) {
				throw new Error("User is Not Verified");
			}
			if (
				ifPatientExistsWithCredentials.isDeleted ||
				ifPatientExistsWithCredentials.status === UserStatus.DELETED
			) {
				throw new Error("User is Deleted");
			}

			user = await prisma.user.update({
				where: {
					id: ifPatientExistsWithCredentials.id,
				},
				data: {
					googleId: googleIdTokenPayload.sub,
				},
			});
		} else {
			user = await prisma.user.create({
				data: {
					name: googleIdTokenPayload.name,
					email: googleIdTokenPayload.email,
					role: Role.PATIENT,
					googleId: googleIdTokenPayload.sub,
					authProvider: AuthProvider.GOOGLE,
					emailVerified: true,
					patient: {
						create: {
							name: googleIdTokenPayload.name,
							email: googleIdTokenPayload.email,
						},
					},
				},
			});
		}
	}

	if (!user) {
		throw new Error("User Not Found");
	}

	if (user.status === UserStatus.BLOCKED) {
		throw new Error("User is Blocked");
	}
	if (user.isDeleted || user.status === UserStatus.DELETED) {
		throw new Error("User is Deleted");
	}

	const jwtPayload = {
		userId: user.id,
		name: user.name,
		email: user.email,
		role: user.role,
	};

	const accessToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_access_secret,
		config.jwt_access_expires_in as SignOptions,
	);

	const refreshToken = jwtUtils.createToken(
		jwtPayload,
		config.jwt_refresh_secret,
		config.jwt_refresh_expires_in as SignOptions,
	);

	return {
		accessToken,
		refreshToken,
	};
};

const forgotPassword = async(payload: IForgotPasswordPayload) => {
	const {email}= payload;

	const isUserExits = await prisma.user.findUnique({
		where: {email}
	})

	if(!isUserExits){
		throw new Error("user not exists");
	}

	if(!isUserExits.emailVerified){
		throw new Error("user is not verified");
	}

	if(isUserExits.status === UserStatus.BLOCKED){
		throw new Error("user is blocked");
	}

	if(isUserExits.isDeleted || isUserExits.status === UserStatus.DELETED){
		throw new Error("user is deleted");
	}

	if(isUserExits.googleId && isUserExits.authProvider === AuthProvider.GOOGLE){
		throw new Error("please login with google");
	}

	const otp = crypto.randomInt(100000, 1000000).toString();
	const key = `forgot-password:${email}`;

	await redisClient.set(key, otp, {
		expiration: {
			type: "EX",
			value: 5*60, // 5 minutes
		}
	})
	
	const templatePath = path.join(process.cwd(), "src/app/templates/forgot-password.ejs")
	// const templatePath = path.join(__dirname, '../../templates/forgot-password.ejs');

	const htmlContent = await ejs.renderFile(templatePath, {
		brandName: 'PH Healthcare',
		userName: isUserExits.name,
		otp,
		expiryMinutes: 5,
		supportEmail: 'security@carepulsehealth.com',
		currentYear: new Date().getFullYear(),
	});

	await transporter.sendMail({
		from: `"PH Healthcare Security" <${config.email_sender}>`,
		to: isUserExits.email,
		subject: `${otp} is your PH Healthcare password reset code`,
		html: htmlContent,
		text: `Hello ${isUserExits.name},\n\nYour password reset verification code is: ${otp}.\nIt expires in 5 minutes. Do not share this code with anyone.\n\nIf you didn't request this, please contact security@phhealthcare.com.`,
	});

}

const resetPassword = async(payload: IResetPasswordPayload) => {
	const {email, otp, newPassword}= payload;

	const isUserExits = await prisma.user.findUnique({
		where: {email}
	})

	if(!isUserExits){
		throw new Error("user not exists");
	}

	if(!isUserExits.emailVerified){
		throw new Error("user is not verified");
	}

	if(isUserExits.status === UserStatus.BLOCKED){
		throw new Error("user is blocked");
	}

	if(isUserExits.isDeleted || isUserExits.status === UserStatus.DELETED){
		throw new Error("user is deleted");
	}

	if(isUserExits.googleId && isUserExits.authProvider === AuthProvider.GOOGLE){
		throw new Error("please login with google");
	}

	const key = `forgot-password:${email}`;

	const redisOtp = await redisClient.get(key);

	if(!redisOtp){
		throw new Error("OTP expired or not found");
	}

	if(redisOtp !== otp){
		throw new Error("Invalid OTP")
	}

	const hashedPassword = await bcrypt.hash(newPassword, Number(config.bcrypt_salt_rounds));

	await prisma.user.update({
		where: {email},
		data: {
			password: hashedPassword,
		}
	})

	await redisClient.del([key]);

	const templatePath = path.join(process.cwd(), "src/app/templates/reset-password-success.ejs")

	
	const brandName = 'PH Healthcare';
	const supportEmail = 'security@phhealthcare.com';
	const resetUrl = `${config.frontend_url}/reset-password-success`;

	const htmlContent = await ejs.renderFile(templatePath, {
		brandName,
		userName: isUserExits.name,
		changedAt: new Date().toUTCString(),
		ipAddress: "N/A",
		deviceInfo: "N/A",
		resetUrl,
		supportEmail,
		currentYear: new Date().getFullYear(),
	});

	await transporter.sendMail({
		from: `"PH Healthcare Security" <${config.email_sender}>`,
		to: isUserExits.email,
		subject: `Security Alert: Your ${brandName} password was changed`,
		html: htmlContent,
		text: `Hello ${isUserExits.name},\n\nYour ${brandName} password was successfully changed on ${new Date().toUTCString()}.\n\nIf you did not make this change, reset your password immediately at ${resetUrl} or contact ${supportEmail}.`,
	});
}

export const AuthService = {
	registerPatient,
	loginUser,
	getMe,
	refreshToken,
	googleLogin,
	forgotPassword,
	resetPassword,
};
