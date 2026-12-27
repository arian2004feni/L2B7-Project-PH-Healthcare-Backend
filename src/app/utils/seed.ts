import bcrypt from "bcryptjs";
import { Role } from "../../generated/prisma/enums";
import { prisma } from "../lib/prisma";
import config from "../config";

export const seedSuperAdmin = async () => {
  try {
    const isSuperAdminExists = await prisma.user.findFirst({
      where: {
        role: Role.SUPER_ADMIN,
      },
    });

    if (isSuperAdminExists) {
      console.log("Super Admin already exists");
      return;
    }

    const password = config.super_admin_password;
    const email = config.super_admin_email;
    const name = config.super_admin_name;

    if (!password || !email || !name) {
      throw new Error(
        "Super Admin credentials are not set in the environment variables",
      );
    }

    const hashedPassword = await bcrypt.hash(
      password,
      Number(config.bcrypt_salt_rounds),
    );

    const superAdmin = await prisma.user.create({
      data: {
        name,
        email,
        password: hashedPassword,
        role: Role.SUPER_ADMIN,
        needPasswordChange: false,
        emailVerified: true,
      },
    });

    console.log("super admin created: ", superAdmin);
  } catch (error) {
    console.log("error seeding super admin: ", error);
    await prisma.user.delete({
      where: {
        email: config.super_admin_email,
      },
    });
  }
};

// create a tester admin
export const seedTesterAdmin = async () => {
  try {
    const isTesterAdminExists = await prisma.user.findUnique({
      where: {
        email: config.tester_admin_email,
      },
    });

    if (isTesterAdminExists) {
      console.log("Tester Admin already exists");
      return;
    }

    const password = config.tester_admin_password;
    const email = config.tester_admin_email;
    const name = config.tester_admin_name;

    if (!password || !email || !name) {
      throw new Error(
        "Tester Admin credentials are not set in the environment variables",
      );
    }

    const hashedPassword = await bcrypt.hash(
      password,
      Number(config.bcrypt_salt_rounds),
    );

    const testerAdmin = await prisma.user.create({
      data: {
        name,
        email,
        password: hashedPassword,
        role: Role.ADMIN,
        needPasswordChange: false,
        emailVerified: true,
      },
    });

    console.log("tester admin created: ", testerAdmin);
  } catch (error) {
    console.log("error seeding tester admin: ", error);
    await prisma.user.delete({
      where: {
        email: config.tester_admin_email,
      },
    });
  }
};

// create a tester doctor
export const seedTesterDoctor = async () => {
  try {
    const isTesterDoctorExists = await prisma.user.findUnique({
      where: {
        email: config.tester_doctor_email,
      },
    });

    if (isTesterDoctorExists) {
      console.log("Tester Doctor already exists");
      return;
    }

    const password = config.tester_doctor_password;
    const email = config.tester_doctor_email;
    const name = config.tester_doctor_name;

    if (!password || !email || !name) {
      throw new Error(
        "Tester Doctor credentials are not set in the environment variables",
      );
    }

    const hashedPassword = await bcrypt.hash(
      password,
      Number(config.bcrypt_salt_rounds),
    );

    const testerDoctor = await prisma.user.create({
      data: {
        name,
        email,
        password: hashedPassword,
        role: Role.DOCTOR,
        needPasswordChange: false,
        emailVerified: true,
      },
    });

    console.log("tester doctor created: ", testerDoctor);
  } catch (error) {
    console.log("error seeding tester doctor: ", error);
    await prisma.user.delete({
      where: {
        email: config.tester_doctor_email,
      },
    });
  }
};
