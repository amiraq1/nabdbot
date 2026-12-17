package com.amnabd.nabdbot.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.PauseCircleOutline
import androidx.compose.material.icons.rounded.Psychology
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTheme

private enum class MemoryStatus {
    PENDING_REVIEW,
    ACTIVE,
    DISABLED
}

private data class MemoryFact(
    val id: Int,
    val contentAr: String,
    val contentEn: String,
    val sourceAr: String,
    val sourceEn: String,
    val status: MemoryStatus
)

@Composable
fun MemoryScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val extendedColors = NabdbotTheme.extendedColors

    var facts by remember {
        mutableStateOf(
            listOf(
                MemoryFact(
                    id = 1,
                    contentAr = "يفضّل المستخدم تلخيص التقارير الأسبوعية على شكل نقاط تنفيذية مختصرة صباح كل أحد.",
                    contentEn = "User prefers weekly report summaries as concise bullet points every Sunday morning.",
                    sourceAr = "المصدر: محادثة #14 — وضع النقاش",
                    sourceEn = "Source: Chat #14 — Discussion mode",
                    status = MemoryStatus.PENDING_REVIEW
                ),
                MemoryFact(
                    id = 2,
                    contentAr = "لغة المراسلات الرسمية المعتمدة مع فريق الهندسة هي العربية مع إبقاء المصطلحات التقنية بالإنجليزية.",
                    contentEn = "Official team communication uses Arabic with English technical terms preserved.",
                    sourceAr = "المصدر: مسودة بريد Q4",
                    sourceEn = "Source: Q4 email draft",
                    status = MemoryStatus.PENDING_REVIEW
                ),
                MemoryFact(
                    id = 3,
                    contentAr = "عدم جدولة اجتماعات عمل بعد الساعة 17:00 بتوقيت الرياض.",
                    contentEn = "Avoid scheduling work meetings after 17:00 Riyadh time.",
                    sourceAr = "المصدر: إعدادات التفضيل السابقة",
                    sourceEn = "Source: Previous preference settings",
                    status = MemoryStatus.ACTIVE
                )
            )
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md),
        verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
    ) {
        Text(
            text = if (isRtl) "مراجعة الذاكرة" else "Memory Review",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )
        Text(
            text = if (isRtl) {
                "راجع الحقائق المستخلصة مع مصدرها قبل اعتمادها في الذاكرة الدائمة."
            } else {
                "Review extracted facts and their sources before persisting them."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = colorScheme.onSurfaceVariant
        )

        if (facts.isEmpty()) {
            Surface(
                shape = MaterialTheme.shapes.extraLarge,
                color = colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(NabdbotSpacing.xl),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Psychology,
                        contentDescription = null,
                        tint = colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(32.dp)
                    )
                    Text(
                        text = if (isRtl) "لا توجد حقائق ذاكرة حالياً" else "No memory facts remaining",
                        style = MaterialTheme.typography.titleMedium,
                        color = colorScheme.onSurface
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md),
                contentPadding = PaddingValues(bottom = NabdbotSpacing.lg)
            ) {
                items(facts, key = { it.id }) { fact ->
                    MemoryFactCard(
                        fact = fact,
                        isRtl = isRtl,
                        extendedColors = extendedColors,
                        onApprove = {
                            facts = facts.map {
                                if (it.id == fact.id) it.copy(status = MemoryStatus.ACTIVE) else it
                            }
                        },
                        onDisable = {
                            facts = facts.map {
                                if (it.id == fact.id) it.copy(status = MemoryStatus.DISABLED) else it
                            }
                        },
                        onDelete = {
                            facts = facts.filterNot { it.id == fact.id }
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun MemoryFactCard(
    fact: MemoryFact,
    isRtl: Boolean,
    extendedColors: com.amnabd.nabdbot.ui.theme.NabdbotExtendedColors,
    onApprove: () -> Unit,
    onDisable: () -> Unit,
    onDelete: () -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme

    val (statusLabel, badgeBg, badgeFg) = when (fact.status) {
        MemoryStatus.PENDING_REVIEW -> Triple(
            if (isRtl) "قيد المراجعة" else "Pending Review",
            extendedColors.warningContainer,
            extendedColors.onWarningContainer
        )
        MemoryStatus.ACTIVE -> Triple(
            if (isRtl) "مفعّلة" else "Active",
            extendedColors.successContainer,
            extendedColors.onSuccessContainer
        )
        MemoryStatus.DISABLED -> Triple(
            if (isRtl) "معطّلة" else "Disabled",
            colorScheme.surfaceContainerHighest,
            colorScheme.onSurfaceVariant
        )
    }

    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(NabdbotSpacing.lg),
            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = colorScheme.secondaryContainer
                ) {
                    Text(
                        text = if (isRtl) fact.sourceAr else fact.sourceEn,
                        style = MaterialTheme.typography.labelSmall,
                        color = colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = badgeBg
                ) {
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = badgeFg,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }
            }

            Text(
                text = if (isRtl) fact.contentAr else fact.contentEn,
                style = MaterialTheme.typography.bodyLarge,
                color = colorScheme.onSurface
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Button(
                    onClick = onApprove,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colorScheme.primary,
                        contentColor = colorScheme.onPrimary
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (isRtl) "اعتماد" else "Approve",
                        style = MaterialTheme.typography.labelMedium
                    )
                }

                OutlinedButton(
                    onClick = onDisable,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.PauseCircleOutline, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (isRtl) "تعطيل" else "Disable",
                        style = MaterialTheme.typography.labelMedium
                    )
                }

                TextButton(
                    onClick = onDelete,
                    colors = ButtonDefaults.textButtonColors(contentColor = colorScheme.error),
                    modifier = Modifier.heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (isRtl) "حذف" else "Delete",
                        style = MaterialTheme.typography.labelMedium
                    )
                }
            }
        }
    }
}
