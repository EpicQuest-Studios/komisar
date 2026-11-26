import { z } from "zod";
import { SortOrderSchema } from "@komisar/contracts";

export const limitQueryParam = z.coerce.number().int().min(1).max(500).optional();
export const cursorQueryParam = z.string().min(1).max(4096).optional();
export const orderQueryParam = SortOrderSchema.optional();
